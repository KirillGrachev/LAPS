//! Преобразования времени Active Directory.
//!
//! AD хранит моменты времени в формате **FILETIME**: число 100-наносекундных
//! интервалов с 1 января 1601 г. UTC. В LAPS встречаются три его представления:
//! * `ms-Mcs-AdmPwdExpirationTime` (legacy) и `msLAPS-PasswordExpirationTime`
//!   (Windows LAPS) - **десятичная** строка, например `133600000000000000`;
//! * поле `t` JSON-объекта `msLAPS-Password` - **шестнадцатеричная** строка
//!   без префикса, например `1d8161b41c41cde` (см. MS LAPS schema reference).
//!
//! Фронтенд получает/отправляет время в RFC 3339 с локальным смещением
//! (`2026-10-07T12:00:00+03:00`) и наивные локальные строки из datetime-пикера
//! (`2026-10-07T12:00`).

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// Разница между эпохой FILETIME (1601-01-01) и Unix-эпохой в 100-нс интервалах
/// (11 644 473 600 секунд × 10⁷).
const FILETIME_UNIX_EPOCH_DIFF: i64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;

/// FILETIME -> UTC-момент. Отклоняет вырожденные значения (0, отрицательные,
/// за пределами представимого диапазона).
pub fn filetime_to_utc(filetime: i64) -> Option<OffsetDateTime> {
    if filetime <= 0 {
        return None;
    }
    let secs = filetime
        .checked_sub(FILETIME_UNIX_EPOCH_DIFF)?
        .div_euclid(TICKS_PER_SECOND);
    let nanos = (filetime.rem_euclid(TICKS_PER_SECOND) * 100) as u32;
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()
}

/// UTC-момент -> FILETIME. `None` при переполнении i64 (вырожденные даты
/// у границ RepresentableDateTime).
pub fn utc_to_filetime(datetime: OffsetDateTime) -> Option<i64> {
    datetime
        .unix_timestamp()
        .checked_mul(TICKS_PER_SECOND)?
        .checked_add(FILETIME_UNIX_EPOCH_DIFF)?
        .checked_add((datetime.nanosecond() / 100) as i64)
}

/// Разбор десятичного FILETIME из строковых атрибутов AD.
/// Пробелы и нецифровые хвосты не допускаются - только целое число.
pub fn parse_filetime_decimal(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

/// Разбор шестнадцатеричного FILETIME (поле `t` в JSON `msLAPS-Password`).
pub fn parse_filetime_hex(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(trimmed, 16).ok()
}

/// Наивная локальная строка (`2026-10-07T12:00[:00]`) -> FILETIME.
/// Неоднозначные/несуществующие локальные моменты (перевод часов) отклоняются.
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

    // Проверяем смещения вокруг момента, а не только «наивный UTC»: иначе
    // на переходе летнего времени можно получить сдвиг на час.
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
    // 0 - несуществующее время, 2 - неоднозначное: оба случая отклоняем.
    (candidates.len() == 1)
        .then_some(candidates[0])
        .and_then(utc_to_filetime)
}

/// FILETIME -> RFC 3339 в локальном часовом поясе (контракт фронтенда).
pub fn filetime_to_rfc3339_local(filetime: i64) -> Option<String> {
    let utc = filetime_to_utc(filetime)?;
    let offset = UtcOffset::local_offset_at(utc).ok()?;
    utc.to_offset(offset).format(&Rfc3339).ok()
}

/// Текущий момент в FILETIME. Текущее время всегда в диапазоне FILETIME,
/// поэтому переполнение здесь недостижимо.
pub fn now_filetime() -> i64 {
    utc_to_filetime(OffsetDateTime::now_utc()).expect("текущее время всегда в диапазоне FILETIME")
}

/// Текущий момент в RFC 3339 с локальным смещением (для аудита).
pub fn now_rfc3339_local() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    now.format(&Rfc3339).unwrap_or_default()
}

/// Читаемый вид времени аудита: `2026-10-05 13:42:07.123 +03:00`.
pub fn pretty_timestamp(rfc: &str) -> String {
    let Ok(dt) = OffsetDateTime::parse(rfc, &Rfc3339) else {
        return rfc.to_string();
    };
    dt.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3] [offset_hour sign:mandatory]:[offset_minute]"
    ))
    .unwrap_or_else(|_| rfc.to_string())
}

/// Читаемый вид -> RFC 3339 (для контракта UI).
pub fn machine_timestamp(pretty: &str) -> Option<String> {
    let dt = OffsetDateTime::parse(
        pretty,
        &format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3] [offset_hour sign:mandatory]:[offset_minute]"
        ),
    )
    .ok()?;
    dt.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory]:[offset_minute]"
    ))
    .ok()
}

/// Метка для имени gzip-архива аудита: `2026-10-05-134207`.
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

    /// Точное FILETIME из документации MS LAPS (`t` = `1d8161b41c41cde`).
    const MS_LAPS_REF_FILETIME: i64 = 0x1d8161b41c41cde;

    #[test]
    /// 2023-04-11T00:00:00Z (день выхода Windows LAPS) - эталонное значение.
    fn converts_known_filetime_values() {
        let reference = datetime!(2023-04-11 00:00:00 UTC);
        let ft = utc_to_filetime(reference).expect("конвертация");
        assert_eq!(ft, 133_256_448_000_000_000);
        assert_eq!(filetime_to_utc(ft), Some(reference));
    }

    #[test]
    /// Точность FILETIME - 100 нс; наносекундный остаток усекается.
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
    /// Значение из документации MS LAPS: 1d8161b41c41cde.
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
    /// Граница: i64::MAX разбирается точно, всё больше - отклоняется.
    fn rejects_hex_filetime_overflow() {
        let max = format!("{:x}", i64::MAX);
        assert_eq!(parse_filetime_hex(&max), Some(i64::MAX));
        let overflow = format!("{:x}", i128::from(i64::MAX) + 1);
        assert_eq!(parse_filetime_hex(&overflow), None);
    }

    #[test]
    /// Форматы datetime-пикера и ручного ввода.
    fn parses_local_naive_datetime_strings() {
        assert!(parse_local_naive_to_filetime("2026-10-07T12:00").is_some());
        assert!(parse_local_naive_to_filetime("2026-10-07T12:00:30").is_some());
        assert!(parse_local_naive_to_filetime("2026-10-07 12:00").is_some());
        assert!(parse_local_naive_to_filetime("07.10.2026 12:00").is_none());
        assert!(parse_local_naive_to_filetime("2026-13-45T99:99").is_none());
        // Несуществующая дата отклоняется на разборе формата, find_map
        // не должен находить «похожий» формат.
        assert!(parse_local_naive_to_filetime("2026-02-31T12:00").is_none());
        assert!(parse_local_naive_to_filetime("2026-02-31 12:00:00").is_none());
    }

    #[test]
    /// RFC 3339 с локальным смещением - date-fns parseISO читает его как есть.
    fn formats_expiration_for_frontend() {
        let ft = 133_256_448_000_000_000;
        let formatted = filetime_to_rfc3339_local(ft).expect("format");
        assert!(formatted.starts_with("2023-04-1"), "{formatted}");
        assert!(formatted.contains('T'));
    }
}
