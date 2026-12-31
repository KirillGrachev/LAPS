//! Compact audit ordering index. Only the requested page is decrypted twice.
//!
//! The cache holds source identity and row locators with keyed fingerprints,
//! not decrypted events or timestamp strings. Cold sort keys are wiped.

use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{
    archive,
    migration::MAX_GZIP_MEDIA_BYTES,
    parse_line,
    reader::{read_bounded_line, AuditLine},
    AuditEvent, AuditPage, ARCHIVE_SUFFIX, MAX_ARCHIVES, MAX_AUDIT_RECORD_BYTES,
    MAX_AUDIT_SOURCE_BYTES,
};
use crate::error::AppError;

const MAX_SOURCES: usize = MAX_ARCHIVES + 1;
const MAX_DECODED_TOTAL: usize = MAX_SOURCES * MAX_AUDIT_SOURCE_BYTES;
// Exact timestamp bytes plus fixed sort metadata. Valid rows have enough
// framing overhead for this conservative bound; fail explicitly if not.
const MAX_COLD_INDEX_BYTES: usize = 2 * MAX_DECODED_TOTAL;
const OFFSET_BITS: u32 = 28;
const OFFSET_MASK: u32 = (1 << OFFSET_BITS) - 1;
const MAX_PAGE_SERIALIZED_BYTES: usize = 64 * 1024 * 1024;
const PAGE_ENVELOPE_RESERVE: usize = 128;

fn audit_error(code: &'static str) -> AppError {
    AppError::Audit(code.into())
}

#[derive(Debug)]
pub(super) enum HistoryError {
    Changed,
    App(AppError),
}

impl From<AppError> for HistoryError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

// Standard HMAC-SHA256 with a fresh random 256-bit key, truncated to 128
// bits. Fingerprints detect stale selected rows without storing plaintext.
struct Fingerprinter {
    inner_pad: Zeroizing<[u8; 64]>,
    outer_pad: Zeroizing<[u8; 64]>,
}

impl Fingerprinter {
    fn new() -> Result<Self, AppError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| audit_error("AUDIT_HISTORY_RANDOM_FAILED"))?;
        Ok(Self::from_key(&key))
    }

    fn from_key(key: &[u8; 32]) -> Self {
        let mut inner_pad = Zeroizing::new([0x36; 64]);
        let mut outer_pad = Zeroizing::new([0x5c; 64]);
        for (index, byte) in key.iter().enumerate() {
            inner_pad[index] ^= byte;
            outer_pad[index] ^= byte;
        }
        Self {
            inner_pad,
            outer_pad,
        }
    }

    fn hash(&self, row: &[u8]) -> [u8; 16] {
        let mut inner = Sha256::new();
        inner.update(&self.inner_pad[..]);
        inner.update(row);
        let mut outer = Sha256::new();
        outer.update(&self.outer_pad[..]);
        outer.update(inner.finalize());
        let digest = outer.finalize();
        let mut result = [0; 16];
        result.copy_from_slice(&digest[..16]);
        result
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct RowRef {
    location: u32,
    fingerprint: [u8; 16],
}

impl RowRef {
    fn new(source: usize, offset: usize, fingerprint: [u8; 16]) -> Result<Self, AppError> {
        if source >= MAX_SOURCES || offset > OFFSET_MASK as usize {
            return Err(audit_error("AUDIT_HISTORY_INDEX_LIMIT"));
        }
        Ok(Self {
            location: ((source as u32) << OFFSET_BITS) | offset as u32,
            fingerprint,
        })
    }
    fn source(self) -> usize {
        (self.location >> OFFSET_BITS) as usize
    }
    fn offset(self) -> usize {
        (self.location & OFFSET_MASK) as usize
    }
}

#[repr(C)]
struct SortRow {
    reference: RowRef,
    key_offset: u32,
    key_len: u32,
}

impl SortRow {
    fn key<'a>(&self, arenas: &'a [Zeroizing<Vec<u8>>]) -> &'a [u8] {
        let offset = self.key_offset as usize;
        &arenas[self.reference.source()][offset..offset + self.key_len as usize]
    }
}

struct Source {
    path: PathBuf,
    gzip: bool,
    snapshot: Option<archive::SourceSnapshot>,
}

pub(super) struct HistoryIndex {
    sources: Vec<Source>,
    rows: Vec<RowRef>,
    fingerprint: Fingerprinter,
    inventory_incomplete: bool,
    pub(super) incomplete: bool,
}

fn wipe_event(event: &mut AuditEvent) {
    event.ts.zeroize();
    event.actor.zeroize();
    event.target.zeroize();
    event.flavor.zeroize();
    event.code.zeroize();
    event.details.zeroize();
}

pub(super) fn wipe_page(page: &mut AuditPage) {
    for event in &mut page.entries {
        wipe_event(event);
    }
}

struct ColdEvent(AuditEvent);
impl Drop for ColdEvent {
    fn drop(&mut self) {
        wipe_event(&mut self.0);
    }
}

// Amortized bounded growth without an unbounded allocation attempt.
fn reserve_bounded<T>(items: &mut Vec<T>, additional: usize, cap: usize) -> Result<(), AppError> {
    let needed = items
        .len()
        .checked_add(additional)
        .ok_or_else(|| audit_error("AUDIT_HISTORY_INDEX_LIMIT"))?;
    if needed > cap {
        return Err(audit_error("AUDIT_HISTORY_INDEX_LIMIT"));
    }
    if needed > items.capacity() {
        let next = items.capacity().saturating_mul(2).max(needed).min(cap);
        items
            .try_reserve_exact(next - items.len())
            .map_err(|_| audit_error("AUDIT_HISTORY_INDEX_LIMIT"))?;
    }
    Ok(())
}

impl HistoryIndex {
    pub(super) fn build(
        paths: Vec<PathBuf>,
        inventory_incomplete: bool,
    ) -> Result<Self, HistoryError> {
        if paths.len() > MAX_SOURCES {
            return Err(audit_error("AUDIT_HISTORY_INDEX_LIMIT").into());
        }
        let fingerprint = Fingerprinter::new()?;
        let mut sources = Vec::with_capacity(paths.len());
        let mut arenas: Vec<_> = (0..paths.len())
            .map(|_| Zeroizing::new(Vec::new()))
            .collect();
        let mut sorted = Vec::<SortRow>::new();
        let mut logical_bytes = 0usize;
        let mut incomplete = inventory_incomplete;
        if incomplete {
            tracing::warn!("Audit archive inventory incomplete");
        }
        let mut row = Zeroizing::new(Vec::new());

        for (source_index, path) in paths.into_iter().enumerate() {
            let gzip = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(ARCHIVE_SUFFIX));
            let mut source = Source {
                path,
                gzip,
                snapshot: None,
            };
            let mut file = match archive::open_source(&source.path, false) {
                Ok(file) => file,
                Err(error) if !gzip && error.kind() == io::ErrorKind::NotFound => {
                    sources.push(source);
                    continue;
                }
                Err(_) => {
                    incomplete = true;
                    tracing::warn!(
                        source = source_index + 1,
                        "Audit source could not be opened"
                    );
                    sources.push(source);
                    continue;
                }
            };
            let before = match archive::snapshot(&file) {
                Ok(snapshot) => snapshot,
                Err(_) => {
                    incomplete = true;
                    tracing::warn!(
                        source = source_index + 1,
                        "Audit source metadata unavailable"
                    );
                    sources.push(source);
                    continue;
                }
            };
            if gzip && before.length > MAX_GZIP_MEDIA_BYTES as u64 {
                incomplete = true;
                tracing::warn!(
                    source = source_index + 1,
                    "Audit source reached compressed byte limit"
                );
            }
            let mut reader: Box<dyn BufRead + '_> = if gzip {
                Box::new(BufReader::new(MultiGzDecoder::new(
                    (&mut file).take(MAX_GZIP_MEDIA_BYTES as u64),
                )))
            } else {
                Box::new(BufReader::new(&mut file))
            };
            let mut remaining = MAX_AUDIT_SOURCE_BYTES;
            let mut skipped = 0usize;
            let mut oversized = 0usize;
            loop {
                let offset = MAX_AUDIT_SOURCE_BYTES - remaining;
                match read_bounded_line(
                    reader.as_mut(),
                    &mut row,
                    MAX_AUDIT_RECORD_BYTES,
                    &mut remaining,
                ) {
                    Ok(AuditLine::Record) => {}
                    Ok(AuditLine::Oversized) => {
                        oversized += 1;
                        continue;
                    }
                    Ok(AuditLine::End) => break,
                    Ok(AuditLine::BudgetExhausted) => {
                        incomplete = true;
                        tracing::warn!(
                            source = source_index + 1,
                            "Audit source reached decoded byte limit"
                        );
                        break;
                    }
                    Err(_) => {
                        incomplete = true;
                        tracing::warn!(source = source_index + 1, "Audit source read failed");
                        break;
                    }
                }
                let Ok(line) = std::str::from_utf8(&row) else {
                    skipped += 1;
                    continue;
                };
                let Some(event) = parse_line(line) else {
                    if !line.trim().is_empty() && !line.starts_with('#') {
                        skipped += 1;
                    }
                    continue;
                };
                let event = ColdEvent(event);
                let key = event.0.ts.as_bytes();
                logical_bytes = logical_bytes
                    .checked_add(key.len() + std::mem::size_of::<SortRow>())
                    .filter(|value| *value <= MAX_COLD_INDEX_BYTES)
                    .ok_or_else(|| audit_error("AUDIT_HISTORY_INDEX_LIMIT"))?;
                let arena = &mut arenas[source_index];
                reserve_bounded(arena, key.len(), MAX_AUDIT_SOURCE_BYTES)?;
                reserve_bounded(
                    &mut sorted,
                    1,
                    MAX_COLD_INDEX_BYTES / std::mem::size_of::<SortRow>(),
                )?;
                let key_offset = arena.len() as u32;
                arena.extend_from_slice(key);
                sorted.push(SortRow {
                    reference: RowRef::new(source_index, offset, fingerprint.hash(&row))?,
                    key_offset,
                    key_len: key.len() as u32,
                });
            }
            drop(reader);
            if archive::snapshot(&file).map_err(|_| HistoryError::Changed)? != before {
                return Err(HistoryError::Changed);
            }
            source.snapshot = Some(before);
            sources.push(source);
            if skipped > 0 || oversized > 0 {
                incomplete = true;
                tracing::warn!(
                    source = source_index + 1,
                    skipped,
                    oversized,
                    "Audit source contains unreadable rows"
                );
            }
        }
        // Location order is the same unique chronological write sequence as
        // valid-event seq (skipped physical rows do not alter relative order).
        sorted.sort_unstable_by(|a, b| {
            b.key(&arenas)
                .cmp(a.key(&arenas))
                .then(b.reference.location.cmp(&a.reference.location))
        });
        drop(arenas);
        let mut rows = Vec::new();
        rows.try_reserve_exact(sorted.len())
            .map_err(|_| audit_error("AUDIT_HISTORY_INDEX_LIMIT"))?;
        rows.extend(sorted.into_iter().map(|row| row.reference));
        Ok(Self {
            sources,
            rows,
            fingerprint,
            inventory_incomplete,
            incomplete,
        })
    }

    /// Check all source descriptors before/after a page; an incomplete index
    /// remains usable only while its discovered readable media stay unchanged.
    pub(super) fn matches(&self, paths: &[PathBuf], inventory_incomplete: bool) -> bool {
        if self.inventory_incomplete != inventory_incomplete || self.sources.len() != paths.len() {
            return false;
        }
        self.sources.iter().zip(paths).all(|(source, path)| {
            if &source.path != path {
                return false;
            }
            let current = archive::open_source(path, false)
                .and_then(|file| archive::snapshot(&file))
                .ok();
            current == source.snapshot
        })
    }

    pub(super) fn page(&self, limit: usize, offset: usize) -> Result<AuditPage, HistoryError> {
        self.page_with_budget(limit, offset, MAX_PAGE_SERIALIZED_BYTES)
    }

    pub(super) fn page_with_budget(
        &self,
        limit: usize,
        offset: usize,
        budget: usize,
    ) -> Result<AuditPage, HistoryError> {
        let total = self.rows.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let mut refs: Vec<_> = self.rows[start..end].iter().copied().enumerate().collect();
        refs.sort_unstable_by_key(|(_, row)| row.location);
        let mut page = PageBuilder::new(refs.len(), budget)?;
        let mut row = Zeroizing::new(Vec::new());
        let mut begin = 0;
        while begin < refs.len() {
            let source_index = refs[begin].1.source();
            let mut last = begin + 1;
            while last < refs.len() && refs[last].1.source() == source_index {
                last += 1;
            }
            let source = &self.sources[source_index];
            let mut file =
                archive::open_source(&source.path, false).map_err(|_| HistoryError::Changed)?;
            let before = archive::snapshot(&file).map_err(|_| HistoryError::Changed)?;
            if source.snapshot.as_ref() != Some(&before) {
                return Err(HistoryError::Changed);
            }
            if source.gzip {
                let mut reader = BufReader::new(MultiGzDecoder::new(
                    (&mut file).take(MAX_GZIP_MEDIA_BYTES as u64),
                ));
                let mut remaining = MAX_AUDIT_SOURCE_BYTES;
                for &(rank, reference) in &refs[begin..last] {
                    let position = MAX_AUDIT_SOURCE_BYTES - remaining;
                    let skip = reference
                        .offset()
                        .checked_sub(position)
                        .ok_or(HistoryError::Changed)?;
                    skip_bytes(&mut reader, skip, &mut remaining)?;
                    self.read_page_row(
                        &mut reader,
                        &mut row,
                        &mut remaining,
                        reference,
                        rank,
                        &mut page,
                    )?;
                }
            } else {
                for &(rank, reference) in &refs[begin..last] {
                    file.seek(SeekFrom::Start(reference.offset() as u64))
                        .map_err(|_| HistoryError::Changed)?;
                    let mut reader = BufReader::new(&mut file);
                    let mut remaining = MAX_AUDIT_SOURCE_BYTES
                        .checked_sub(reference.offset())
                        .ok_or(HistoryError::Changed)?;
                    self.read_page_row(
                        &mut reader,
                        &mut row,
                        &mut remaining,
                        reference,
                        rank,
                        &mut page,
                    )?;
                }
            }
            if archive::snapshot(&file).map_err(|_| HistoryError::Changed)? != before {
                return Err(HistoryError::Changed);
            }
            begin = last;
        }
        Ok(AuditPage {
            entries: page.finish()?,
            total,
            incomplete: self.incomplete,
        })
    }

    fn read_page_row(
        &self,
        reader: &mut impl BufRead,
        row: &mut Vec<u8>,
        remaining: &mut usize,
        reference: RowRef,
        rank: usize,
        page: &mut PageBuilder,
    ) -> Result<(), HistoryError> {
        if read_bounded_line(reader, row, MAX_AUDIT_RECORD_BYTES, remaining)
            .map_err(|_| HistoryError::Changed)?
            != AuditLine::Record
            || self.fingerprint.hash(row) != reference.fingerprint
        {
            return Err(HistoryError::Changed);
        }
        let line = std::str::from_utf8(row).map_err(|_| HistoryError::Changed)?;
        let event = parse_line(line).ok_or(HistoryError::Changed)?;
        page.insert(rank, event)?;
        Ok(())
    }
}

fn skip_bytes(
    reader: &mut impl BufRead,
    mut count: usize,
    remaining: &mut usize,
) -> Result<(), HistoryError> {
    if count > *remaining {
        return Err(HistoryError::Changed);
    }
    while count > 0 {
        let available = reader.fill_buf().map_err(|_| HistoryError::Changed)?;
        if available.is_empty() {
            return Err(HistoryError::Changed);
        }
        let consumed = available.len().min(count);
        reader.consume(consumed);
        count -= consumed;
        *remaining -= consumed;
    }
    Ok(())
}

struct PageBudget {
    remaining: usize,
    exceeded: bool,
}
impl Write for PageBudget {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.remaining {
            self.exceeded = true;
            return Err(io::Error::other("Audit page byte budget exceeded"));
        }
        self.remaining -= data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PageBuilder {
    rows: Vec<Option<AuditEvent>>,
    budget: PageBudget,
}
impl PageBuilder {
    fn new(count: usize, budget: usize) -> Result<Self, AppError> {
        let remaining = budget
            .checked_sub(PAGE_ENVELOPE_RESERVE + count)
            .ok_or_else(|| audit_error("AUDIT_PAGE_TOO_LARGE"))?;
        Ok(Self {
            rows: (0..count).map(|_| None).collect(),
            budget: PageBudget {
                remaining,
                exceeded: false,
            },
        })
    }
    fn insert(&mut self, rank: usize, mut event: AuditEvent) -> Result<(), AppError> {
        // Count actual escaped JSON bytes without allocating a serialized
        // copy. Never shorten a page, which would skip offsets in the UI.
        if serde_json::to_writer(&mut self.budget, &event).is_err() {
            wipe_event(&mut event);
            return Err(audit_error(if self.budget.exceeded {
                "AUDIT_PAGE_TOO_LARGE"
            } else {
                "AUDIT_PAGE_SERIALIZE_FAILED"
            }));
        }
        if self.rows.get(rank).is_none_or(Option::is_some) {
            wipe_event(&mut event);
            return Err(audit_error("AUDIT_HISTORY_INDEX_INVALID"));
        }
        self.rows[rank] = Some(event);
        Ok(())
    }
    fn finish(mut self) -> Result<Vec<AuditEvent>, AppError> {
        if self.rows.iter().any(Option::is_none) {
            return Err(audit_error("AUDIT_HISTORY_INDEX_INVALID"));
        }
        Ok(std::mem::take(&mut self.rows)
            .into_iter()
            .flatten()
            .collect())
    }
}
impl Drop for PageBuilder {
    fn drop(&mut self) {
        for event in self.rows.iter_mut().flatten() {
            wipe_event(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_fingerprint_matches_standard_hmac_sha256_vector() {
        // RFC 4231 test case 1, key padded to 32 bytes (HMAC zero padding).
        let mut key = [0; 32];
        key[..20].fill(0x0b);
        let hash = Fingerprinter::from_key(&key).hash(b"Hi There");
        assert_eq!(
            hash,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b
            ]
        );
    }

    #[test]
    fn locator_is_compact_and_orders_source_then_offset() {
        assert_eq!(std::mem::size_of::<RowRef>(), 20);
        assert_eq!(std::mem::size_of::<SortRow>(), 28);
        let older = RowRef::new(1, MAX_AUDIT_SOURCE_BYTES - 1, [0; 16]).unwrap();
        let newer = RowRef::new(2, 0, [0; 16]).unwrap();
        assert!(older.location < newer.location);
        assert_eq!(older.source(), 1);
        assert_eq!(older.offset(), MAX_AUDIT_SOURCE_BYTES - 1);
        assert!(RowRef::new(MAX_SOURCES, 0, [0; 16]).is_err());
    }
}
