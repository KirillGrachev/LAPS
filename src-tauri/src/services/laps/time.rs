//! Active Directory time conversions.
//!
//! AD stores instants in **FILETIME** format: the number of 100-nanosecond
//! intervals since 1601-01-01 UTC. Three representations of it appear in LAPS:
//! * `ms-Mcs-AdmPwdExpirationTime` (legacy) and `msLAPS-PasswordExpirationTime`
//!   (Windows LAPS) - **decimal** strings, e.g. `133600000000000000`;
//! * the `t` field of the `msLAPS-Password` JSON object - a **hexadecimal**
//!   string without prefix, e.g. `1d8161b41c41cde` (see the MS LAPS schema
//!   reference).
//!
//! The frontend receives/sends time as RFC 3339 with a local offset
//! (`2026-10-07T12:00:00+03:00`) and naive local strings from datetime pickers
//! (`2026-10-07T12:00`).

use time::format_description::{well_known::Rfc3339, StaticFormatDescription};
use time::macros::format_description;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// Difference between the FILETIME epoch (1601-01-01) and the Unix epoch,
/// in 100-ns intervals (11 644 473 600 seconds × 10⁷).
const FILETIME_UNIX_EPOCH_DIFF: i64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;
const NANOS_PER_TICK: u32 = 100;

/// FILETIME -> UTC instant. Rejects degenerate values (0, negative,
/// outside the representable range).
pub fn filetime_to_utc(filetime: i64) -> Option<OffsetDateTime> {
    if filetime <= 0 {
        return None;
    }
    let secs = filetime
        .checked_sub(FILETIME_UNIX_EPOCH_DIFF)?
        .div_euclid(TICKS_PER_SECOND);
    let nanos = (filetime.rem_euclid(TICKS_PER_SECOND) * i64::from(NANOS_PER_TICK)) as u32;
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()
}

/// UTC instant -> FILETIME. `None` on i64 overflow (degenerate dates
/// at the RepresentableDateTime boundaries).
pub fn utc_to_filetime(datetime: OffsetDateTime) -> Option<i64> {
    datetime
        .unix_timestamp()
        .checked_mul(TICKS_PER_SECOND)?
        .checked_add(FILETIME_UNIX_EPOCH_DIFF)?
        .checked_add((datetime.nanosecond() / NANOS_PER_TICK) as i64)
}

/// Parses a decimal FILETIME from AD string attributes.
/// Surrounding whitespace is trimmed; anything non-numeric is rejected.
pub fn parse_filetime_decimal(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

/// Parses a hexadecimal FILETIME (the `t` field in the `msLAPS-Password` JSON).
pub fn parse_filetime_hex(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(trimmed, 16).ok()
}

/// Naive local string (`2026-10-07T12:00[:00]`) -> FILETIME.
/// Ambiguous/nonexistent local instants (clock changes) are rejected.
pub fn parse_local_naive_to_filetime(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let formats = [
        format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]"),
        format_description!("[year]-[month]-[day]T[hour]:[minute]"),
        format_description!("[year]-[month]-[day] [hour]:[minute]:[second]"),
        format_description!("[year]-[month]-[day] [hour]:[minute]"),
    ];
    let naive = formats
        .iter()
        .find_map(|f| PrimitiveDateTime::parse(trimmed, *f).ok())?;

    // Probe offsets around the instant instead of treating it as naive UTC;
    // otherwise a daylight-saving transition can shift the result by an hour.
    let probe = naive.assume_utc();
    let mut offsets = Vec::new();
    for delta in [-Duration::hours(1), Duration::ZERO, Duration::hours(1)] {
        if let Ok(offset) = UtcOffset::local_offset_at(probe + delta) {
            offsets.push(offset);
            for shift in [-3600, 3600] {
                if let Ok(shifted) = UtcOffset::from_whole_seconds(offset.whole_seconds() + shift) {
                    offsets.push(shifted);
                }
            }
        }
    }
    offsets.sort_by_key(|offset| offset.whole_seconds());
    offsets.dedup();

    let mut candidates = Vec::new();
    for offset in offsets {
        let instant = naive.assume_offset(offset);
        let Ok(actual) = UtcOffset::local_offset_at(instant) else {
            continue;
        };
        if actual != offset {
            continue;
        }
        let local = instant.to_offset(actual);
        if local.date() == naive.date() && local.time() == naive.time() {
            candidates.push(instant);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    // 0 - nonexistent time, 2 - ambiguous: both cases are rejected.
    (candidates.len() == 1)
        .then_some(candidates[0])
        .and_then(utc_to_filetime)
}

/// FILETIME -> RFC 3339 in the local timezone (frontend contract).
pub fn filetime_to_rfc3339_local(filetime: i64) -> Option<String> {
    let utc = filetime_to_utc(filetime)?;
    let offset = UtcOffset::local_offset_at(utc).ok()?;
    utc.to_offset(offset).format(&Rfc3339).ok()
}

/// Current instant as FILETIME. Current time is always within the FILETIME
/// range, so overflow is unreachable here.
pub fn now_filetime() -> i64 {
    utc_to_filetime(OffsetDateTime::now_utc()).expect("текущее время всегда в диапазоне FILETIME")
}

/// Current instant as RFC 3339 with local offset (for audit).
pub fn now_rfc3339_local() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    now.format(&Rfc3339).unwrap_or_default()
}

const PRETTY_FORMAT: StaticFormatDescription =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3] [offset_hour sign:mandatory]:[offset_minute]");

/// Human-readable audit timestamp: `2026-10-05 13:42:07.123 +03:00`.
pub fn pretty_timestamp(rfc: &str) -> String {
    let Ok(dt) = OffsetDateTime::parse(rfc, &Rfc3339) else {
        return rfc.to_string();
    };
    dt.format(PRETTY_FORMAT).unwrap_or_else(|_| rfc.to_string())
}

/// Human-readable view -> RFC 3339 (UI contract).
pub fn machine_timestamp(pretty: &str) -> Option<String> {
    let dt = OffsetDateTime::parse(pretty, &PRETTY_FORMAT).ok()?;
    dt.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory]:[offset_minute]"
    ))
    .ok()
}

/// Stamp for the audit gzip archive filename: `2026-10-05-134207`.
pub fn archive_stamp_local() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    now.format(format_description!(
        "[year]-[month]-[day]-[hour][minute][second]"
    ))
    .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    /// Exact FILETIME from the MS LAPS documentation (`t` = `1d8161b41c41cde`).
    const MS_LAPS_REF_FILETIME: i64 = 0x1d8161b41c41cde;

    #[test]
    /// 2023-04-11T00:00:00Z (Windows LAPS release day) - reference value.
    fn converts_known_filetime_values() {
        let reference = datetime!(2023-04-11 00:00:00 UTC);
        let ft = utc_to_filetime(reference).expect("конвертация");
        assert_eq!(ft, 133_256_448_000_000_000);
        assert_eq!(filetime_to_utc(ft), Some(reference));
    }

    #[test]
    /// FILETIME precision is 100 ns; the sub-100ns remainder is truncated.
    fn roundtrips_subsecond_precision() {
        let moment = datetime!(2026-10-05 12:34:56.1234567 UTC);
        let ft = utc_to_filetime(moment).expect("конвертация");
        let back = filetime_to_utc(ft).expect("обратная конвертация");
        assert_eq!(back.unix_timestamp(), moment.unix_timestamp());
        assert!((back.nanosecond() as i64 - moment.nanosecond() as i64).abs() < 100);
    }

    #[test]
    fn rejects_degenerate_filetimes() {
        assert_eq!(filetime_to_utc(0), None);
        assert_eq!(filetime_to_utc(-1), None);
    }

    #[test]
    fn parses_decimal_filetime_strings() {
        assert_eq!(
            parse_filetime_decimal("133600000000000000"),
            Some(133_600_000_000_000_000)
        );
        assert_eq!(
            parse_filetime_decimal(" 133600000000000000 "),
            Some(133_600_000_000_000_000)
        );
        assert_eq!(parse_filetime_decimal(""), None);
        assert_eq!(parse_filetime_decimal("133abc"), None);
        assert_eq!(parse_filetime_decimal("-133"), None);
        assert_eq!(parse_filetime_decimal("99999999999999999999999"), None);
    }

    #[test]
    /// Value from the MS LAPS documentation: 1d8161b41c41cde.
    fn parses_hex_filetime_strings() {
        let ft = parse_filetime_hex("1d8161b41c41cde").expect("hex parse");
        assert_eq!(ft, MS_LAPS_REF_FILETIME);
        assert!(filetime_to_utc(ft).is_some());
        assert_eq!(
            parse_filetime_hex("0x1d8161b41c41cde"),
            Some(MS_LAPS_REF_FILETIME)
        );
        assert_eq!(parse_filetime_hex("zzz"), None);
        assert_eq!(parse_filetime_hex(""), None);
    }

    #[test]
    /// Boundary: i64::MAX parses exactly, anything larger is rejected.
    fn rejects_hex_filetime_overflow() {
        let max = format!("{:x}", i64::MAX);
        assert_eq!(parse_filetime_hex(&max), Some(i64::MAX));
        let overflow = format!("{:x}", i128::from(i64::MAX) + 1);
        assert_eq!(parse_filetime_hex(&overflow), None);
    }

    #[test]
    /// Formats from datetime pickers and manual input.
    fn parses_local_naive_datetime_strings() {
        assert!(parse_local_naive_to_filetime("2026-10-07T12:00").is_some());
        assert!(parse_local_naive_to_filetime("2026-10-07T12:00:30").is_some());
        assert!(parse_local_naive_to_filetime("2026-10-07 12:00").is_some());
        assert!(parse_local_naive_to_filetime("07.10.2026 12:00").is_none());
        assert!(parse_local_naive_to_filetime("2026-13-45T99:99").is_none());
        // A nonexistent date is rejected during format parsing; find_map
        // must not match a "similar" format.
        assert!(parse_local_naive_to_filetime("2026-02-31T12:00").is_none());
        assert!(parse_local_naive_to_filetime("2026-02-31 12:00:00").is_none());
    }

    #[test]
    /// RFC 3339 with local offset - date-fns parseISO reads it as-is.
    fn formats_expiration_for_frontend() {
        let ft = 133_256_448_000_000_000;
        let formatted = filetime_to_rfc3339_local(ft).expect("format");
        assert!(formatted.starts_with("2023-04-1"), "{formatted}");
        assert!(formatted.contains('T'));
    }
}
