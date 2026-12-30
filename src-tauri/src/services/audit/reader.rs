//! Bounded physical-row reader for local audit media.
//!
//! A malformed record is not an I/O failure: its bytes have been consumed and
//! the next record can still be read. A persistent I/O/decompression error is
//! returned at once so the caller can stop that source instead of spinning.
use std::io::{self, BufRead};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuditLine {
    Record,
    Oversized,
    End,
    BudgetExhausted,
}

/// Read one physical row, excluding LF and a preceding CR, while retaining at
/// most `max_row_bytes` bytes. Drain oversized rows without retaining them.
/// `remaining` bounds decoded bytes consumed from this medium (including LF).
/// When exhausted mid-row, do not return a truncated record as complete.
pub(crate) fn read_bounded_line<R: BufRead + ?Sized>(
    reader: &mut R,
    row: &mut Vec<u8>,
    max_row_bytes: usize,
    remaining: &mut usize,
) -> io::Result<AuditLine> {
    row.clear();
    let mut oversized = false;
    loop {
        // Even when the budget is zero, a bounded buffered read tells us
        // whether we reached EOF exactly at the budget boundary.
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if oversized {
                AuditLine::Oversized
            } else if row.is_empty() {
                AuditLine::End
            } else {
                AuditLine::Record
            });
        }
        if *remaining == 0 {
            row.clear();
            return Ok(AuditLine::BudgetExhausted);
        }

        let window = &available[..available.len().min(*remaining)];
        let newline = window.iter().position(|&byte| byte == b'\n');
        let data_len = newline.unwrap_or(window.len());
        let consumed = data_len + usize::from(newline.is_some());

        if !oversized {
            if data_len <= max_row_bytes.saturating_sub(row.len()) {
                row.extend_from_slice(&window[..data_len]);
            } else {
                oversized = true;
                row.clear();
            }
        }
        reader.consume(consumed);
        *remaining -= consumed;

        if newline.is_some() {
            if oversized {
                return Ok(AuditLine::Oversized);
            }
            if row.last() == Some(&b'\r') {
                row.pop();
            }
            return Ok(AuditLine::Record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    #[test]
    fn normal_empty_crlf_and_unterminated_rows() {
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"abc\r\n\nend"));
        let mut row = Vec::new();
        let mut budget = 100;
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert_eq!(&row, b"abc");
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert!(row.is_empty());
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert_eq!(&row, b"end");
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::End
        );
        assert_eq!(budget, 91);
    }

    #[test]
    fn oversized_row_is_drained_and_next_row_is_read() {
        let mut input = vec![b'x'; 200_000];
        input.extend_from_slice(b"\nvalid\n");
        let mut reader = BufReader::with_capacity(19, Cursor::new(input));
        let mut row = Vec::new();
        let mut budget = 300_000;
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 32, &mut budget).unwrap(),
            AuditLine::Oversized
        );
        assert!(row.is_empty());
        assert!(row.capacity() <= 64);
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 32, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert_eq!(&row, b"valid");
    }

    #[test]
    fn invalid_utf8_is_a_consumed_record_not_a_stream_failure() {
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"\xffx\nnext\n"));
        let mut row = Vec::new();
        let mut budget = 100;
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert!(std::str::from_utf8(&row).is_err());
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 8, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert_eq!(&row, b"next");
    }

    #[test]
    fn budget_does_not_return_truncated_record_and_exact_eof_is_valid() {
        let mut reader = BufReader::with_capacity(3, Cursor::new(b"123456789\nnext\n"));
        let mut row = Vec::new();
        let mut budget = 6;
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 32, &mut budget).unwrap(),
            AuditLine::BudgetExhausted
        );
        assert!(row.is_empty());
        assert_eq!(budget, 0);

        let mut reader = BufReader::with_capacity(3, Cursor::new(b"valid"));
        let mut budget = 5;
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 5, &mut budget).unwrap(),
            AuditLine::Record
        );
        assert_eq!(&row, b"valid");
        assert_eq!(
            read_bounded_line(&mut reader, &mut row, 5, &mut budget).unwrap(),
            AuditLine::End
        );
    }

    #[test]
    fn persistent_io_failure_is_returned_immediately() {
        struct Fault {
            calls: usize,
        }
        impl Read for Fault {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                Err(io::Error::other("synthetic read error"))
            }
        }
        let mut reader = BufReader::new(Fault { calls: 0 });
        let mut row = Vec::new();
        let mut budget = 100;
        let result = read_bounded_line(&mut reader, &mut row, 8, &mut budget);
        assert!(result.is_err());
        assert_eq!(reader.get_ref().calls, 1);
    }
}
