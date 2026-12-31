use super::*;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kmaruda-laps-audit-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(windows)]
#[test]
fn migrate_file_encrypts_plaintext_and_preserves_structure() {
    let dir = temp_dir("migrate-encrypt");
    let log = dir.join(LOG_FILE);
    fs::write(&log, "# заголовок\nlegacy-line-1\n\nlegacy-line-2\n").unwrap();

    let logger = AuditLogger::new(dir.clone());
    logger.migrate_legacy_plaintext();

    let content = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "# заголовок");
    assert!(lines[1].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
    assert_eq!(lines[2], "");
    assert!(lines[3].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
    assert!(!content.contains("legacy-line-1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrate_legacy_plaintext_is_idempotent() {
    let dir = temp_dir("migrate-idempotent");
    let log = dir.join(LOG_FILE);
    fs::write(&log, "# comment\nlegacy-line-1\nlegacy-line-2\n").unwrap();

    let logger = AuditLogger::new(dir.clone());
    logger.migrate_legacy_plaintext();
    let first = fs::read_to_string(&log).unwrap();
    logger.migrate_legacy_plaintext();
    let second = fs::read_to_string(&log).unwrap();

    assert_eq!(first, second);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn migrate_legacy_plaintext_handles_gzip_archive() {
    let dir = temp_dir("migrate-gzip");
    let archive_path = dir.join(format!("{ARCHIVE_PREFIX}20260101-120000{ARCHIVE_SUFFIX}"));
    let plaintext = "# header\nlegacy-archive-line-1\nlegacy-archive-line-2\n";
    let file = File::create(&archive_path).unwrap();
    let mut encoder = GzEncoder::new(file, Compression::default());
    encoder.write_all(plaintext.as_bytes()).unwrap();
    encoder.finish().unwrap();

    let logger = AuditLogger::new(dir.clone());
    logger.migrate_legacy_plaintext();

    let file = File::open(&archive_path).unwrap();
    let mut decoded = String::new();
    BufReader::new(GzDecoder::new(file))
        .read_to_string(&mut decoded)
        .unwrap();
    let lines: Vec<&str> = decoded.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], "# header");
    assert!(lines[1].starts_with(crate::services::secure::ENCRYPTED_PREFIX));
    assert!(lines[2].starts_with(crate::services::secure::ENCRYPTED_PREFIX));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// A failing seal aborts the migration: the temp file must not receive
/// plaintext, otherwise the unencrypted lines survive the "migration".
fn sealing_failure_writes_no_plaintext() {
    let input = "legacy-line-1\nlegacy-line-2\n";
    let reader: Box<dyn BufRead> = Box::new(BufReader::new(input.as_bytes()));
    let mut writer = Vec::new();
    let broken = |line: &str| -> Result<String, AppError> {
        let _ = line;
        Err(AppError::Audit("seal broken".into()))
    };

    let result = migration::write_lines(reader, &mut writer, broken);
    assert!(result.is_err(), "сбой шифрования прерывает миграцию");
    assert!(writer.is_empty(), "plaintext не попадает в временный файл");
}

#[test]
fn concurrent_appends_do_not_lose_events() {
    let logger = Arc::new(AuditLogger::new(temp_dir("concurrent")));
    let mut handles = Vec::new();
    for worker in 0..4 {
        let logger = Arc::clone(&logger);
        handles.push(std::thread::spawn(move || {
            for index in 0..25 {
                logger.append(AuditLogger::event(
                    format!("worker-{worker}"),
                    AuditAction::Login,
                    format!("event-{index}"),
                    "OK",
                ));
            }
        }));
    }
    for handle in handles {
        handle.join().expect("audit worker");
    }

    let page = logger.list(500, 0).expect("audit page");
    assert_eq!(page.total, 100);
    assert_eq!(page.entries.len(), 100);
}

#[test]
fn appends_and_lists_events_newest_first() {
    let dir = temp_dir("list");
    let logger = AuditLogger::new(dir.clone());

    for i in 0..5 {
        logger.append(AuditLogger::event(
            "TEST\\user@PC".into(),
            AuditAction::Search,
            format!("WS{i:02}"),
            "OK",
        ));
    }
    let page = logger.list(10, 0).expect("страница");
    assert_eq!(page.total, 5);
    assert_eq!(page.entries.first().unwrap().target, "WS04");
    assert_eq!(page.entries.last().unwrap().target, "WS00");

    let page = logger.list(2, 2).expect("страница");
    assert_eq!(page.total, 5);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].target, "WS02");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// Two events with equal ts: the last written event goes first
/// in the "newest first" output.
fn same_ts_events_ordered_newest_written_first() {
    let dir = temp_dir("same-ts");
    let logger = AuditLogger::new(dir.clone());
    let ts = "2026-10-05T13:42:07.123+03:00";

    logger.append(AuditEvent {
        ts: ts.into(),
        actor: "TEST\\user@PC".into(),
        action: AuditAction::Search,
        target: "WS01".into(),
        flavor: None,
        code: "OK".into(),
        details: None,
    });
    logger.append(AuditEvent {
        ts: ts.into(),
        actor: "TEST\\user@PC".into(),
        action: AuditAction::Search,
        target: "WS02".into(),
        flavor: None,
        code: "OK".into(),
        details: None,
    });

    let page = logger.list(10, 0).expect("страница");
    assert_eq!(page.total, 2);
    assert_eq!(
        page.entries[0].target, "WS02",
        "новее записанное событие идёт первым"
    );
    assert_eq!(page.entries[1].target, "WS01");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn latest_page_is_correct_on_large_history() {
    let dir = temp_dir("list-large");
    let logger = AuditLogger::new(dir.clone());
    for i in 0..600 {
        logger.append(AuditLogger::event(
            "TEST\\user@PC".into(),
            AuditAction::Search,
            format!("WS{i:04}"),
            "OK",
        ));
    }

    let page = logger.list(10, 0).expect("страница");
    assert_eq!(page.total, 600);
    assert_eq!(page.entries.len(), 10);
    assert_eq!(page.entries.first().unwrap().target, "WS0599");
    assert_eq!(page.entries.last().unwrap().target, "WS0590");

    let page = logger.list(10, 590).expect("страница");
    assert_eq!(page.total, 600);
    assert_eq!(page.entries.len(), 10);
    assert_eq!(page.entries.first().unwrap().target, "WS0009");
    assert_eq!(page.entries.last().unwrap().target, "WS0000");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// The first page is built from the media, the second from the cache;
/// appending an event resets the cache, and the next page sees the new
/// event.
fn list_cache_hit_matches_cold_path_and_append_invalidates() {
    let dir = temp_dir("list-cache");
    let logger = AuditLogger::new(dir.clone());
    for i in 0..7 {
        logger.append(AuditLogger::event(
            "TEST\\user@PC".into(),
            AuditAction::Search,
            format!("WS{i:02}"),
            "OK",
        ));
    }

    assert!(logger.cached_index().is_none(), "кэш пуст до первого list");
    let cold = logger.list(3, 0).expect("страница");
    assert!(logger.cached_index().is_some(), "кэш заполнен первым list");
    let hot = logger.list(3, 0).expect("страница");
    assert_eq!(cold.total, hot.total);
    let targets = |page: &AuditPage| {
        page.entries
            .iter()
            .map(|e| e.target.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(targets(&cold), targets(&hot));

    logger.append(AuditLogger::event(
        "TEST\\user@PC".into(),
        AuditAction::Search,
        "WS07".into(),
        "OK",
    ));
    assert!(logger.cached_index().is_none(), "append сбросил кэш");
    let fresh = logger.list(10, 0).expect("страница");
    assert_eq!(fresh.total, 8);
    assert_eq!(fresh.entries.first().unwrap().target, "WS07");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// Archiving the previous run resets the cache: the next page collects
/// events from the archive and from the new log.
fn archive_previous_run_invalidates_cache() {
    let dir = temp_dir("list-cache-archive");
    let logger = AuditLogger::new(dir.clone());
    for i in 0..3 {
        logger.append(AuditLogger::event(
            "TEST\\user@PC".into(),
            AuditAction::Search,
            format!("WS{i:02}"),
            "OK",
        ));
    }

    let before = logger.list(10, 0).expect("страница");
    assert_eq!(before.total, 3);
    assert!(logger.cached_index().is_some());

    logger.archive_previous_run();
    assert!(logger.cached_index().is_none(), "архивация сбросила кэш");

    logger.append(AuditLogger::event(
        "TEST\\user@PC".into(),
        AuditAction::Search,
        "WS03".into(),
        "OK",
    ));
    let after = logger.list(10, 0).expect("страница");
    assert_eq!(after.total, 4);
    assert_eq!(after.entries.first().unwrap().target, "WS03");
    assert!(
        after.entries.iter().any(|e| e.target == "WS00"),
        "события из архива видны в выдаче"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn header_is_written_into_existing_empty_log() {
    let dir = temp_dir("list-empty-header");
    let logger = AuditLogger::new(dir.clone());
    fs::write(logger.log_path(), "").expect("пустой журнал");
    logger.append(AuditLogger::event(
        "TEST\\user@PC".into(),
        AuditAction::Search,
        "WS01".into(),
        "OK",
    ));

    let content = fs::read_to_string(logger.log_path()).expect("чтение журнала");
    assert!(content.starts_with(FILE_HEADER));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// Header + one entry. On Windows the file line is DPAPI-encrypted and
/// contains no plaintext names; the "file -> event" roundtrip preserves
/// the fields.
fn file_lines_are_encrypted_and_roundtrip() {
    let dir = temp_dir("format");
    let logger = AuditLogger::new(dir.clone());
    logger.append(AuditEvent {
        ts: "2026-10-05T13:42:07.123+03:00".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::SearchFailed,
        target: "ws99".into(),
        flavor: None,
        code: "COMPUTER_NOT_FOUND".into(),
        details: Some("Компьютер не найден | проверьте имя".into()),
    });

    let content = fs::read_to_string(logger.log_path()).expect("чтение");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with('#'));
    let line = lines[2];
    #[cfg(windows)]
    {
        assert!(line.starts_with(secure::ENCRYPTED_PREFIX), "{line}");
        assert!(!line.contains("COMPUTER_NOT_FOUND"), "{line}");
        assert!(!line.contains("ws99"), "{line}");
        assert!(!line.contains("ivanov"), "{line}");
    }
    #[cfg(not(windows))]
    {
        assert!(
            line.starts_with("2026-10-05 13:42:07.123 +03:00 | "),
            "{line}"
        );
        assert!(
            line.contains("| search_failed    | COMPUTER_NOT_FOUND | ws99"),
            "{line}"
        );
        assert!(!line.splitn(7, " | ").nth(6).unwrap().contains(" | "));
    }

    let parsed = parse_line(line).expect("разбор");
    assert_eq!(parsed.ts, "2026-10-05T13:42:07.123+03:00");
    assert_eq!(parsed.action, AuditAction::SearchFailed);
    assert_eq!(parsed.code, "COMPUTER_NOT_FOUND");
    assert_eq!(parsed.target, "ws99");
    assert_eq!(parsed.flavor, None);
    assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");
    assert_eq!(
        parsed.details.as_deref(),
        Some("Компьютер не найден / проверьте имя")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reads_legacy_plaintext_lines() {
    let line = "2026-10-05 13:42:07.123 +03:00 | search           | OK               | WS01               | windows_plain     | KMARUDA\\ivanov@HELP-01";
    let parsed = parse_line(line).expect("legacy plaintext");
    assert_eq!(parsed.target, "WS01");
    assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");
    assert_eq!(parsed.action, AuditAction::Search);
}

#[test]
fn skips_corrupted_and_foreign_lines() {
    let dir = temp_dir("corrupt");
    let logger = AuditLogger::new(dir.clone());
    logger.append(AuditLogger::event(
        "A\\b@C".into(),
        AuditAction::Copy,
        "WS01".into(),
        "OK",
    ));
    let mut content = fs::read_to_string(logger.log_path()).unwrap();
    content.push_str("{ старый json из первой версии }\nслучайный мусор\n");
    fs::write(logger.log_path(), content).unwrap();

    let page = logger.list(10, 0).expect("страница");
    assert_eq!(
        page.total, 1,
        "битые строки пропускаются, валидная читается"
    );

    let _ = fs::remove_dir_all(&dir);
    assert!(page.incomplete);
}

#[test]
/// Microseconds are normalized to milliseconds, whole seconds get an
/// explicit fraction: the column width is always constant.
/// Corrupt input does not parse.
fn pretty_and_machine_timestamps_roundtrip_to_millis() {
    let rfc = "2026-01-31T09:00:00.005-05:00";
    assert_eq!(machine_ts(&pretty_ts(rfc)).as_deref(), Some(rfc));
    assert_eq!(
        machine_ts(&pretty_ts("2026-01-31T09:00:00+03:00")).as_deref(),
        Some("2026-01-31T09:00:00.000+03:00")
    );
    assert_eq!(
        pretty_ts("2026-01-31T09:00:00.123456+03:00"),
        "2026-01-31 09:00:00.123 +03:00"
    );
    assert_eq!(machine_ts("мусор"), None);
}

#[test]
/// "Previous run": three events in the live file.
/// "New run" start: the live file went into a gzip archive.
/// An empty archive is not read as events, but the old ones are
/// available via list. The current run writes a new live file;
/// pagination is continuous: new live-file events first, then archived.
fn archives_previous_run_and_paginates_across_archives() {
    let dir = temp_dir("archive");
    let logger = AuditLogger::new(dir.clone());

    for i in 0..3 {
        logger.append(AuditLogger::event(
            "OLD\run@PC".into(),
            AuditAction::Search,
            format!("OLD{i}"),
            "OK",
        ));
    }
    assert!(logger.log_path().exists());

    logger.archive_previous_run();
    assert!(!logger.log_path().exists(), "живой файл упакован");
    let archives = logger.archives();
    assert!(!archives.incomplete);
    assert_eq!(archives.paths.len(), 1);
    assert!(archives.paths[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .ends_with(".log.gz"));

    let page = logger.list(10, 0).expect("страница из архива");
    assert_eq!(page.total, 3);
    assert_eq!(page.entries[0].target, "OLD2");

    for i in 0..4 {
        logger.append(AuditLogger::event(
            "NEW\run@PC".into(),
            AuditAction::Copy,
            format!("NEW{i}"),
            "OK",
        ));
    }
    let page = logger.list(10, 0).expect("сквозная страница");
    assert_eq!(page.total, 7);
    assert_eq!(page.entries[0].target, "NEW3");
    assert_eq!(page.entries[6].target, "OLD0");

    let page = logger.list(3, 4).expect("смещение в архив");
    assert_eq!(page.entries[0].target, "OLD2");
    assert_eq!(page.entries[2].target, "OLD0");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn serializes_ipc_contract_in_camel_case() {
    let event = AuditEvent {
        ts: "2026-10-05T14:00:00+03:00".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::RotateFailed,
        target: "WS01".into(),
        flavor: Some("windows_plain".into()),
        code: "PERMISSION_DENIED".into(),
        details: Some("rc=50".into()),
    };
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["action"], "rotate_failed");
    assert_eq!(json["code"], "PERMISSION_DENIED");
    assert!(json.get("details").is_some());

    let event = AuditLogger::event("a".into(), AuditAction::Search, "WS01".into(), "OK");
    let json = serde_json::to_value(&event).unwrap();
    assert!(json.get("flavor").is_none(), "None-поля не сериализуются");
    assert!(json.get("details").is_none());
}

#[test]
/// Injection into target/details: newlines and the column separator
/// must not split the record or shift its columns.
fn malicious_fields_do_not_split_or_shift_the_record() {
    let event = AuditEvent {
        ts: "2026-10-05T13:42:07.123+03:00".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::SearchFailed,
        target: "ws\n01 | ok".into(),
        flavor: None,
        code: "COMPUTER_NOT_FOUND".into(),
        details: Some("first\nsecond | injected".into()),
    };

    let line = format_line(&event);
    assert_eq!(line.lines().count(), 1, "запись остаётся одной строкой");
    assert!(!line.contains('\n') && !line.contains('\r'));

    let parsed = parse_line(&line).expect("разбор");
    assert_eq!(parsed.action, AuditAction::SearchFailed);
    assert_eq!(parsed.code, "COMPUTER_NOT_FOUND");
    assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");
    assert_eq!(parsed.target, "ws_01 / ok");
    assert_eq!(parsed.details.as_deref(), Some("first_second / injected"));
}

#[test]
/// code/ts were the only fields without sanitization: a newline forged a
/// physical line and `|` shifted the columns on read-back.
fn malicious_code_and_ts_do_not_split_or_shift_the_record() {
    let event = AuditEvent {
        ts: "2026-10-05T13:42:07.123+03:00".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::SearchFailed,
        target: "ws01".into(),
        flavor: None,
        code: "ERR\nCODE|inj".into(),
        details: None,
    };

    let line = format_line(&event);
    assert_eq!(line.lines().count(), 1, "запись остаётся одной строкой");
    assert!(!line.contains('\n') && !line.contains('\r'));

    let parsed = parse_line(&line).expect("разбор");
    assert_eq!(parsed.code, "ERR_CODE/inj");
    assert_eq!(parsed.action, AuditAction::SearchFailed);
    assert_eq!(parsed.actor, "KMARUDA\\ivanov@HELP-01");

    // A hostile ts stays inside one column and is dropped as unreadable
    // instead of becoming a forged record.
    let hostile = AuditEvent {
        ts: "2026-10-05T13:42:07.123+03:00\nfake | code".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::Copy,
        target: "ws01".into(),
        flavor: None,
        code: "OK".into(),
        details: None,
    };
    let hostile_line = format_line(&hostile);
    assert_eq!(hostile_line.lines().count(), 1);
    assert!(parse_line(&hostile_line).is_none());
}

#[test]
/// End-to-end: an appended event with a hostile target stays exactly
/// one record; the separator inside details is normalized.
fn appended_malicious_event_stays_one_record() {
    let dir = temp_dir("injection");
    let logger = AuditLogger::new(dir.clone());
    logger.append(AuditEvent {
        ts: "2026-10-05T13:42:07.123+03:00".into(),
        actor: "KMARUDA\\ivanov@HELP-01".into(),
        action: AuditAction::Copy,
        target: "ws\n01 | fake".into(),
        flavor: None,
        code: "OK".into(),
        details: Some("x | y".into()),
    });

    let page = logger.list(10, 0).expect("страница");
    assert_eq!(page.total, 1, "инъекция не создаёт лишних записей");
    assert_eq!(page.entries[0].target, "ws_01 / fake");
    assert_eq!(page.entries[0].details.as_deref(), Some("x / y"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
/// Integrated mode: the string is non-empty in any environment.
fn actor_uses_environment_or_bind_dn() {
    assert_eq!(
        current_actor(false, Some("CN=svc-laps,OU=Service,DC=company,DC=ru")),
        "CN=svc-laps,OU=Service,DC=company,DC=ru"
    );
    assert!(!current_actor(true, None).is_empty());
}

#[test]
fn incomplete_audit_history_keeps_readable_rows_and_retries() {
    let dir = temp_dir("bounded-read");
    let logger = AuditLogger::new(dir.clone());
    let fixture = |target: &str, timestamp: &str| {
        let mut event =
            AuditLogger::event("SYNTHETIC".into(), AuditAction::Search, target.into(), "OK");
        event.ts = timestamp.into();
        serde_json::to_string(&event).unwrap()
    };
    let first = fixture("OLD", "2030-01-01T10:00:00.000+00:00");
    let last = fixture("NEW", "2030-01-01T11:00:00.000+00:00");
    let mut bytes = format!("{first}\n").into_bytes();
    bytes.extend(std::iter::repeat_n(b'x', MAX_AUDIT_RECORD_BYTES + 1));
    bytes.extend_from_slice(b"\n\xffbad\n");
    bytes.extend_from_slice(last.as_bytes());
    fs::write(logger.log_path(), bytes).unwrap();

    let page = logger.list(2, 0).unwrap();
    assert!(page.incomplete);
    assert_eq!(page.total, 2);
    assert_eq!(page.entries[0].target, "NEW");
    assert_eq!(page.entries[1].target, "OLD");
    assert!(logger.cached_index().is_none());
    let older = logger.list(1, 1).unwrap();
    assert_eq!(older.entries[0].target, "OLD");

    // Repair the synthetic test media; partial history must not be cached.
    fs::write(logger.log_path(), format!("{first}\n{last}\n")).unwrap();
    let repaired = logger.list(2, 0).unwrap();
    assert!(!repaired.incomplete);
    assert_eq!(repaired.total, 2);
    assert!(logger.cached_index().is_some());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_broken_synthetic_archive_does_not_hide_the_live_log() {
    let dir = temp_dir("archive-io-error");
    let logger = AuditLogger::new(dir.clone());
    let bad_archive = dir.join(format!("{ARCHIVE_PREFIX}20260101-120000{ARCHIVE_SUFFIX}"));
    // Deliberately invalid fixture, never a real log.
    fs::write(bad_archive, b"synthetic unreadable archive").unwrap();
    let event = AuditLogger::event("SYNTHETIC".into(), AuditAction::Search, "LIVE".into(), "OK");
    fs::write(logger.log_path(), serde_json::to_string(&event).unwrap()).unwrap();

    let page = logger.list(10, 0).unwrap();
    assert!(page.incomplete);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].target, "LIVE");
    assert!(logger.cached_index().is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_names_keep_current_and_legacy_timestamp_formats() {
    for name in [
        "audit-2026-12-31-123456.log.gz",
        "audit-2026-12-31-123456-123.log.gz",
        "audit-2026-12-31-123456-123-02.log.gz",
        "audit-20261231-123456-123-31.log.gz",
        "audit-unknown-123-02.log.gz",
        "audit-20261231-123456.log.gz",
        "audit-20261231-123456-123.log.gz",
        "audit-20240229-000000.log.gz",
        "audit-unknown.log.gz",
        "audit-unknown-123.log.gz",
    ] {
        assert!(archive_name(name), "{name}");
    }
    for name in [
        "audit-notes.log.gz",
        "audit-2026-12-31-123456-.log.gz",
        "audit-2026-12-31-123456-123-01.log.gz",
        "audit-2026-12-31-123456-123-32.log.gz",
        "audit-2026-12-31-123456-123-2.log.gz",
        "audit-2026-12-31-123456-123-02-03.log.gz",
        "audit-2026-12-31-123456-abc.log.gz",
        "audit-2026-12-31-123456-12345678901.log.gz",
        "audit-2026-12-31-12345.log.gz",
        "audit-2026-12-31-123456-Ж.log.gz",
        "audit-2026-12-31-123456.log.gz.tmp",
        "audit-20260229-123456.log.gz",
        "audit-2026-12-31-246000.log.gz",
        "audit-20269931-123456.log.gz",
    ] {
        assert!(!archive_name(name), "{name}");
    }
}

#[test]
fn archive_scan_bounds_entries_and_classification() {
    use std::cell::Cell;
    let visited = Cell::new(0);
    let classified = Cell::new(0);
    let entries = (0..MAX_ARCHIVE_SCAN_ENTRIES + 2).map(|i| {
        visited.set(visited.get() + 1);
        Ok(i)
    });
    let inventory = scan_archive_entries(entries, |_| {
        classified.set(classified.get() + 1);
        Ok(None)
    });
    assert!(inventory.incomplete);
    assert_eq!(visited.get(), MAX_ARCHIVE_SCAN_ENTRIES + 1);
    assert_eq!(classified.get(), MAX_ARCHIVE_SCAN_ENTRIES);
    assert!(inventory.paths.is_empty());

    let exact = scan_archive_entries((0..MAX_ARCHIVE_SCAN_ENTRIES).map(Ok), |_| Ok(None));
    assert!(!exact.incomplete);
}

#[test]
fn archive_scan_reports_iterator_and_classification_errors_and_sorts() {
    use std::io::{Error, ErrorKind};
    let entries = [
        Ok("audit-2026-12-31-123456.log.gz"),
        Err(Error::new(
            ErrorKind::PermissionDenied,
            "synthetic iterator failure",
        )),
        Ok("audit-unknown.log.gz"),
        Ok("invalid"),
        Ok("audit-20261231-123456.log.gz"),
    ];
    let inventory = scan_archive_entries(entries.into_iter(), |name| {
        if archive_name(name) {
            Ok(Some(PathBuf::from(name)))
        } else {
            Err(Error::new(
                ErrorKind::InvalidData,
                "synthetic classification failure",
            ))
        }
    });
    assert!(inventory.incomplete);
    assert_eq!(
        inventory.paths,
        [
            PathBuf::from("audit-unknown.log.gz"),
            PathBuf::from("audit-20261231-123456.log.gz"),
            PathBuf::from("audit-2026-12-31-123456.log.gz"),
        ]
    );
}

#[test]
fn retention_never_deletes_from_incomplete_inventory() {
    let dir = temp_dir("retention-incomplete");
    let logger = AuditLogger::new(dir.clone());
    for i in 0..MAX_ARCHIVES + 2 {
        fs::write(
            dir.join(format!("audit-2026-12-31-{:06}.log.gz", i)),
            b"synthetic",
        )
        .unwrap();
    }
    let foreign = dir.join("audit-20260229-123456.log.gz");
    fs::write(&foreign, b"unrecognized archive-like file").unwrap();
    let unrelated = dir.join("app.log");
    fs::write(&unrelated, b"unrelated").unwrap();
    let incomplete = logger.archives();
    assert!(incomplete.incomplete);
    assert_eq!(incomplete.paths.len(), MAX_ARCHIVES + 2);
    logger.prune_archives();
    assert_eq!(logger.archives().paths.len(), MAX_ARCHIVES + 2);
    assert!(foreign.exists());
    assert!(unrelated.exists());

    // A directory that happens to have a generated name is also unsafe.
    fs::remove_file(&foreign).unwrap();
    let disguised = dir.join("audit-unknown.log.gz");
    fs::create_dir(&disguised).unwrap();
    assert!(logger.archives().incomplete);
    logger.prune_archives();
    assert_eq!(logger.archives().paths.len(), MAX_ARCHIVES + 2);
    assert!(disguised.is_dir());
    fs::remove_dir(&disguised).unwrap();

    // After repairing the inventory, only the newest fourteen names survive.
    logger.prune_archives();
    let complete = logger.archives();
    assert!(!complete.incomplete);
    let expected: Vec<_> = (2..MAX_ARCHIVES + 2)
        .rev()
        .map(|i| dir.join(format!("audit-2026-12-31-{:06}.log.gz", i)))
        .collect();
    assert_eq!(complete.paths, expected);
    assert!(unrelated.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn incomplete_archive_inventory_is_not_cached() {
    let dir = temp_dir("inventory-page");
    let logger = AuditLogger::new(dir.clone());
    logger.append(AuditLogger::event(
        "synthetic actor".into(),
        AuditAction::Search,
        "test-host".into(),
        "OK",
    ));
    let invalid = dir.join("audit-notes.log.gz");
    fs::write(&invalid, b"synthetic invalid name").unwrap();
    let partial = logger.list(10, 0).unwrap();
    assert!(partial.incomplete);
    assert_eq!(partial.total, 1);
    assert_eq!(partial.entries[0].target, "test-host");
    assert!(logger.cached_index().is_none());
    fs::remove_file(invalid).unwrap();
    let repaired = logger.list(10, 0).unwrap();
    assert!(!repaired.incomplete);
    assert_eq!(repaired.total, 1);
    assert!(logger.cached_index().is_some());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn migration_only_visits_retained_archives() {
    let dir = temp_dir("migration-inventory");
    let logger = AuditLogger::new(dir.clone());
    let plaintext = b"synthetic legacy row
";
    for i in 0..MAX_ARCHIVES + 1 {
        let file = File::create(dir.join(format!("audit-2026-12-31-{:06}.log.gz", i))).unwrap();
        let mut encoder = GzEncoder::new(file, Compression::default());
        encoder.write_all(plaintext).unwrap();
        encoder.finish().unwrap();
    }
    logger.migrate_legacy_plaintext();
    for i in 0..MAX_ARCHIVES + 1 {
        let file = File::open(dir.join(format!("audit-2026-12-31-{:06}.log.gz", i))).unwrap();
        let mut decoded = Vec::new();
        GzDecoder::new(file).read_to_end(&mut decoded).unwrap();
        if i == 0 {
            assert_eq!(decoded, plaintext);
        } else {
            assert!(decoded.starts_with(crate::services::secure::ENCRYPTED_PREFIX.as_bytes()));
        }
    }
    assert_eq!(logger.archives().paths.len(), MAX_ARCHIVES + 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inventory_synthetic_work_benchmark() {
    use std::{cell::Cell, time::Instant};
    const COUNT: usize = 40_000;
    // Permuted, valid timestamp names without filesystem or user log access.
    let paths: Vec<_> = (0..COUNT)
        .map(|i| {
            let seconds = (i * 7919) % 40_009;
            let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
            PathBuf::from(format!(
                "audit-2026-12-31-{hour:02}{minute:02}{second:02}.log.gz"
            ))
        })
        .collect();
    let start = Instant::now();
    let mut old: Vec<_> = paths
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(ARCHIVE_PREFIX) && name.ends_with(ARCHIVE_SUFFIX)
                })
        })
        .cloned()
        .collect();
    old.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    let old_elapsed = start.elapsed();
    assert_eq!(old.len(), COUNT);

    let classified = Cell::new(0);
    let start = Instant::now();
    let bounded = scan_archive_entries(paths.iter().cloned().map(Ok), |path| {
        classified.set(classified.get() + 1);
        assert!(path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(archive_name));
        Ok(Some(path))
    });
    let bounded_elapsed = start.elapsed();
    assert!(bounded.incomplete);
    assert_eq!(classified.get(), MAX_ARCHIVE_SCAN_ENTRIES);
    assert_eq!(bounded.paths.len(), MAX_ARCHIVE_SCAN_ENTRIES);
    // On complete input, both implementations keep exactly the same order.
    let mut old_complete = paths[..MAX_ARCHIVE_SCAN_ENTRIES].to_vec();
    old_complete.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    let complete = scan_archive_entries(
        paths[..MAX_ARCHIVE_SCAN_ENTRIES].iter().cloned().map(Ok),
        |path| Ok(Some(path)),
    );
    assert!(!complete.incomplete);
    assert_eq!(complete.paths, old_complete);
    eprintln!("synthetic inventory paths old={COUNT} new={} old_us={} new_us={} (overflow deliberately incomplete, no filesystem)", classified.get(), old_elapsed.as_micros(), bounded_elapsed.as_micros());
}

#[test]
fn archive_publication_primitive_never_clobbers_a_concurrent_winner() {
    use std::sync::Barrier;
    let dir = temp_dir("atomic-publish-race");
    let target = dir.join("completed.gz");
    let gate = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for i in 0..2 {
        let source = dir.join(format!("temp-{i}"));
        let bytes = format!("synthetic contender {i}").into_bytes();
        fs::write(&source, &bytes).unwrap();
        let target = target.clone();
        let gate = gate.clone();
        tasks.push(std::thread::spawn(move || {
            gate.wait();
            (
                source.clone(),
                bytes,
                archive::publish_noclobber(&source, &target),
            )
        }));
    }
    let outcomes: Vec<_> = tasks.into_iter().map(|task| task.join().unwrap()).collect();
    assert_eq!(
        outcomes
            .iter()
            .filter(|(_, _, result)| result.is_ok())
            .count(),
        1
    );
    let (_, winning_bytes, _) = outcomes
        .iter()
        .find(|(_, _, result)| result.is_ok())
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), *winning_bytes);
    let (losing_source, losing_bytes, error) = outcomes
        .iter()
        .find(|(_, _, result)| result.is_err())
        .unwrap();
    assert_eq!(
        error.as_ref().unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(losing_source).unwrap(), *losing_bytes);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_same_second_and_pid_collisions_keep_all_completed_files() {
    let dir = temp_dir("atomic-collisions");
    let logger = AuditLogger::new(dir.clone());
    let stamp = "2026-12-31-120000";
    let pid = 123;
    let stale_temp = dir.join(".audit-archive-123-00.tmp");
    fs::write(&stale_temp, b"pre-existing staging file").unwrap();
    let mut original_archives = Vec::new();
    for i in 0..4 {
        let mut event = AuditLogger::event(
            "synthetic actor".into(),
            AuditAction::Search,
            format!("test-host-{i}"),
            "OK",
        );
        event.ts = format!("2026-12-31T12:00:00.{i:03}+00:00");
        logger.append(event);
        archive::write_current(&dir, &logger.log_path(), stamp, pid, archive::encode).unwrap();
        assert!(!logger.log_path().exists());
        let path = archive::candidate_path(&dir, stamp, pid, i);
        assert!(path.exists());
        assert!(path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(archive_name));
        original_archives.push((path.clone(), fs::read(path).unwrap()));
        for (path, bytes) in &original_archives {
            assert_eq!(fs::read(path).unwrap(), *bytes);
        }
    }
    assert_eq!(fs::read(&stale_temp).unwrap(), b"pre-existing staging file");
    assert!(!dir.join(".audit-archive-123-01.tmp").exists());
    let inventory = logger.archives();
    assert!(!inventory.incomplete);
    assert_eq!(inventory.paths.len(), 4);
    let mut expected: Vec<_> = original_archives
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    expected.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    assert_eq!(inventory.paths, expected);
    // The historical filename ordering stays identical; event timestamps
    // still provide newest-first delivery across all same-second archives.
    let page = logger.list(10, 0).unwrap();
    assert_eq!(page.total, 4);
    assert!(!page.incomplete);
    assert_eq!(
        page.entries
            .iter()
            .map(|event| event.target.as_str())
            .collect::<Vec<_>>(),
        ["test-host-3", "test-host-2", "test-host-1", "test-host-0"]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_partial_gzip_failure_preserves_live_and_existing_archive() {
    let dir = temp_dir("atomic-partial-gzip");
    let logger = AuditLogger::new(dir.clone());
    let live = logger.log_path();
    let stamp = "2026-12-31-120000";
    let existing = archive::candidate_path(&dir, stamp, 123, 0);
    fs::write(&live, b"synthetic live record").unwrap();
    fs::write(&existing, b"existing archive bytes").unwrap();
    let result = archive::write_current(&dir, &live, stamp, 123, |_, mut output| {
        // A partial gzip header was physically written before the injected
        // write failure; neither a partial final file nor the raw error leaks.
        output.write_all(b"\x1f\x8b\x08")?;
        Err(std::io::Error::other("synthetic-private-path"))
    });
    let error = result.unwrap_err().to_string();
    assert!(error.contains("ARCHIVE_ENCODE_FAILED"));
    assert!(!error.contains("synthetic-private-path"));
    assert_eq!(fs::read(&live).unwrap(), b"synthetic live record");
    assert_eq!(fs::read(&existing).unwrap(), b"existing archive bytes");
    assert!(!archive::candidate_path(&dir, stamp, 123, 1).exists());
    assert!(!dir.join(".audit-archive-123-00.tmp").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_target_collision_limit_preserves_every_existing_file() {
    let dir = temp_dir("atomic-target-limit");
    let live = dir.join(LOG_FILE);
    let stamp = "2026-12-31-120000";
    let pid = 123;
    fs::write(&live, b"synthetic live record").unwrap();
    for attempt in 0..archive::MAX_ARCHIVE_NAME_ATTEMPTS {
        fs::write(
            archive::candidate_path(&dir, stamp, pid, attempt),
            attempt.to_le_bytes(),
        )
        .unwrap();
    }
    let result = archive::write_current(&dir, &live, stamp, pid, archive::encode);
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("ARCHIVE_TARGET_COLLISION_LIMIT"));
    assert_eq!(fs::read(&live).unwrap(), b"synthetic live record");
    for attempt in 0..archive::MAX_ARCHIVE_NAME_ATTEMPTS {
        assert_eq!(
            fs::read(archive::candidate_path(&dir, stamp, pid, attempt)).unwrap(),
            attempt.to_le_bytes()
        );
    }
    assert!(!dir.join(".audit-archive-123-00.tmp").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_incomplete_copy_does_not_publish_or_remove_source() {
    let dir = temp_dir("atomic-incomplete-copy");
    let live = dir.join(LOG_FILE);
    let stamp = "2026-12-31-120000";
    fs::write(&live, b"synthetic live record").unwrap();
    let result = archive::write_current(&dir, &live, stamp, 123, |source, output| {
        let (output, copied) = archive::encode(source, output)?;
        Ok((output, copied - 1))
    });
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("ARCHIVE_SOURCE_CHANGED"));
    assert_eq!(fs::read(&live).unwrap(), b"synthetic live record");
    assert!(!archive::candidate_path(&dir, stamp, 123, 0).exists());
    assert!(!dir.join(".audit-archive-123-00.tmp").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn archive_live_handle_pins_source_until_completed_publication() {
    let dir = temp_dir("atomic-source-handle");
    let live = dir.join(LOG_FILE);
    let stamp = "2026-12-31-120000";
    fs::write(&live, b"synthetic live record").unwrap();
    archive::write_current(&dir, &live, stamp, 123, |source, output| {
        assert!(OpenOptions::new().append(true).open(&live).is_err());
        assert!(fs::remove_file(&live).is_err());
        archive::encode(source, output)
    })
    .unwrap();
    assert!(!live.exists());
    let mut decoded = Vec::new();
    GzDecoder::new(File::open(archive::candidate_path(&dir, stamp, 123, 0)).unwrap())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, b"synthetic live record");
    let _ = fs::remove_dir_all(&dir);
}

fn synthetic_seal(line: &str) -> Result<String, AppError> {
    Ok(format!("KMENC1:{line}"))
}

fn gzip_member(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn migration_reader_enforces_exact_row_and_decoded_boundaries() {
    use std::io::{sink, Cursor};
    let mut exact_row = vec![b'x'; MAX_AUDIT_RECORD_BYTES];
    exact_row[0] = b'#';
    exact_row.push(b'\n');
    let mut copied = Vec::new();
    assert!(!migration::write_lines(
        BufReader::new(Cursor::new(&exact_row)),
        &mut copied,
        synthetic_seal
    )
    .unwrap());
    assert_eq!(copied, exact_row);
    let oversized = vec![b'x'; MAX_AUDIT_RECORD_BYTES + 1];
    assert!(migration::write_lines(
        BufReader::new(Cursor::new(oversized)),
        &mut sink(),
        synthetic_seal
    )
    .unwrap_err()
    .to_string()
    .contains("AUDIT_MIGRATION_ROW_LIMIT"));

    let mut exact_source = vec![b'x'; MAX_AUDIT_SOURCE_BYTES];
    for row in exact_source.as_chunks_mut::<1024>().0 {
        row[0] = b'#';
        row[1023] = b'\n';
    }
    assert!(!migration::write_lines(
        BufReader::new(Cursor::new(&exact_source)),
        &mut sink(),
        synthetic_seal
    )
    .unwrap());
    exact_source.push(b'x');
    assert!(migration::write_lines(
        BufReader::new(Cursor::new(exact_source)),
        &mut sink(),
        synthetic_seal
    )
    .unwrap_err()
    .to_string()
    .contains("AUDIT_MIGRATION_DECODED_LIMIT"));
}

#[test]
fn migration_caps_sealed_row_and_total_output() {
    use std::io::{sink, Cursor};
    let row_error = migration::write_lines(
        BufReader::new(Cursor::new(b"legacy\n")),
        &mut sink(),
        |_| Ok("x".repeat(MAX_AUDIT_RECORD_BYTES + 1)),
    )
    .unwrap_err();
    assert!(row_error
        .to_string()
        .contains("AUDIT_MIGRATION_OUTPUT_ROW_LIMIT"));
    let input = "legacy\n".repeat(MAX_AUDIT_SOURCE_BYTES / MAX_AUDIT_RECORD_BYTES + 1);
    let total_error =
        migration::write_lines(BufReader::new(Cursor::new(input)), &mut sink(), |_| {
            Ok("x".repeat(MAX_AUDIT_RECORD_BYTES - 1))
        })
        .unwrap_err();
    assert!(total_error
        .to_string()
        .contains("AUDIT_MIGRATION_OUTPUT_LIMIT"));
}

#[test]
fn migration_invalid_plaintext_and_oversized_unterminated_row_preserve_bytes() {
    let dir = temp_dir("migration-rollback-plain");
    let path = dir.join(LOG_FILE);
    for (bytes, code) in [
        (
            b"valid legacy\n\xff\n".to_vec(),
            "AUDIT_MIGRATION_INVALID_UTF8",
        ),
        (
            vec![b'x'; MAX_AUDIT_RECORD_BYTES + 1],
            "AUDIT_MIGRATION_ROW_LIMIT",
        ),
    ] {
        fs::write(&path, &bytes).unwrap();
        let error = migration::migrate_file(&path, synthetic_seal).unwrap_err();
        assert!(error.to_string().contains(code));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!migration::temp_path(&path, std::process::id(), 0).exists());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_valid_unterminated_rows_normalize_only_on_success() {
    let dir = temp_dir("migration-unterminated-valid");
    let path = dir.join(LOG_FILE);
    fs::write(&path, b"# header\r\nlegacy one\r\nlegacy two").unwrap();
    migration::migrate_file(&path, synthetic_seal).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        b"# header\nKMENC1:legacy one\nKMENC1:legacy two\n"
    );
    let unchanged = b"# header\r\nKMENC1:already sealed";
    fs::write(&path, unchanged).unwrap();
    migration::migrate_file(&path, |_| panic!("sealed rows must not be resealed")).unwrap();
    assert_eq!(fs::read(&path).unwrap(), unchanged);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_concatenated_gzip_members_preserve_all_rows() {
    let dir = temp_dir("migration-multi-gzip");
    let path = dir.join("audit-2026-12-31-120000.log.gz");
    let mut gzip = gzip_member(b"# header\nfirst legacy\n");
    gzip.extend(gzip_member(b"second legacy\nthird legacy"));
    fs::write(&path, gzip).unwrap();
    migration::migrate_file(&path, synthetic_seal).unwrap();
    let mut decoded = Vec::new();
    GzDecoder::new(File::open(&path).unwrap())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(
        decoded,
        b"# header\nKMENC1:first legacy\nKMENC1:second legacy\nKMENC1:third legacy\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_corrupt_gzip_trailing_data_and_decompression_limit_rollback() {
    let dir = temp_dir("migration-gzip-rollback");
    let path = dir.join("audit-2026-12-31-120000.log.gz");
    let mut trailing = gzip_member(b"valid legacy\n");
    trailing.extend_from_slice(b"not another gzip member");
    let mut corrupt = gzip_member(b"valid legacy\n");
    corrupt.truncate(corrupt.len() - 3);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut row = vec![b'x'; 1024];
    row[0] = b'#';
    row[1023] = b'\n';
    for _ in 0..MAX_AUDIT_SOURCE_BYTES / row.len() {
        encoder.write_all(&row).unwrap();
    }
    encoder.write_all(b"x").unwrap();
    let bomb = encoder.finish().unwrap();
    for (bytes, code) in [
        (trailing, "AUDIT_MIGRATION_READ_FAILED"),
        (corrupt, "AUDIT_MIGRATION_READ_FAILED"),
        (bomb, "AUDIT_MIGRATION_DECODED_LIMIT"),
    ] {
        fs::write(&path, &bytes).unwrap();
        let result = migration::migrate_file(&path, synthetic_seal).unwrap_err();
        assert!(result.to_string().contains(code));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!migration::temp_path(&path, std::process::id(), 0).exists());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_seal_failure_after_valid_row_and_temp_collision_preserve_original() {
    let dir = temp_dir("migration-seal-rollback");
    let path = dir.join(LOG_FILE);
    let original = b"first legacy\nsecond legacy\n";
    fs::write(&path, original).unwrap();
    let stale = migration::temp_path(&path, std::process::id(), 0);
    fs::write(&stale, b"existing temp sentinel").unwrap();
    let result = migration::migrate_file(&path, |line| {
        if line == "second legacy" {
            Err(AppError::Audit("synthetic-private-path".into()))
        } else {
            synthetic_seal(line)
        }
    })
    .unwrap_err()
    .to_string();
    assert!(result.contains("AUDIT_MIGRATION_SEAL_FAILED"));
    assert!(!result.contains("synthetic-private-path"));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(&stale).unwrap(), b"existing temp sentinel");
    assert!(!migration::temp_path(&path, std::process::id(), 1).exists());
    migration::migrate_file(&path, synthetic_seal).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        b"KMENC1:first legacy\nKMENC1:second legacy\n"
    );
    assert_eq!(fs::read(&stale).unwrap(), b"existing temp sentinel");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_exhausted_temp_names_never_overwrite_existing_files() {
    let dir = temp_dir("migration-temp-limit");
    let path = dir.join(LOG_FILE);
    fs::write(&path, b"legacy\n").unwrap();
    for attempt in 0..migration::MAX_TEMP_ATTEMPTS {
        fs::write(
            migration::temp_path(&path, std::process::id(), attempt),
            attempt.to_le_bytes(),
        )
        .unwrap();
    }
    assert!(migration::migrate_file(&path, synthetic_seal)
        .unwrap_err()
        .to_string()
        .contains("AUDIT_MIGRATION_TEMP_COLLISION_LIMIT"));
    assert_eq!(fs::read(&path).unwrap(), b"legacy\n");
    for attempt in 0..migration::MAX_TEMP_ATTEMPTS {
        assert_eq!(
            fs::read(migration::temp_path(&path, std::process::id(), attempt)).unwrap(),
            attempt.to_le_bytes()
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn migration_atomic_replace_failure_preserves_original_and_temp_cleanup() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = temp_dir("migration-replace-failure");
    let path = dir.join(LOG_FILE);
    fs::write(&path, b"legacy\n").unwrap();
    // External reader allows reads but denies deletion/replacement.
    let pinned = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    let result = migration::migrate_file(&path, synthetic_seal).unwrap_err();
    assert!(result
        .to_string()
        .contains("AUDIT_MIGRATION_REPLACE_FAILED"));
    assert_eq!(fs::read(&path).unwrap(), b"legacy\n");
    assert!(!migration::temp_path(&path, std::process::id(), 0).exists());
    drop(pinned);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_live_migration_defers_startup_archive_and_append_keeps_new_row_separate() {
    let dir = temp_dir("migration-startup-preserve");
    let logger = AuditLogger::new(dir.clone());
    let original = b"invalid legacy\xff";
    fs::write(logger.log_path(), original).unwrap();
    logger.prepare_previous_run();
    assert_eq!(fs::read(logger.log_path()).unwrap(), original);
    assert!(logger.archives().paths.is_empty());
    logger.append(AuditLogger::event(
        "synthetic actor".into(),
        AuditAction::Search,
        "new-host".into(),
        "OK",
    ));
    let bytes = fs::read(logger.log_path()).unwrap();
    assert!(bytes.starts_with(original));
    assert_eq!(bytes[original.len()], b'\n');
    let page = logger.list(10, 0).unwrap();
    assert!(page.incomplete);
    assert_eq!(page.total, 1);
    assert_eq!(page.entries[0].target, "new-host");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn append_separator_preserves_terminated_and_unterminated_mixed_rows() {
    for terminated in [true, false] {
        let dir = temp_dir(if terminated {
            "append-boundary-terminated"
        } else {
            "append-boundary-unterminated"
        });
        let logger = AuditLogger::new(dir.clone());
        let legacy = AuditLogger::event(
            "synthetic actor".into(),
            AuditAction::Search,
            "legacy-host".into(),
            "OK",
        );
        let sealed = AuditLogger::event(
            "synthetic actor".into(),
            AuditAction::Search,
            "sealed-host".into(),
            "OK",
        );
        let mut original = format_line(&legacy).into_bytes();
        original.push(b'\n');
        original.extend_from_slice(secure::seal_text(&format_line(&sealed)).unwrap().as_bytes());
        if terminated {
            original.push(b'\n');
        }
        fs::write(logger.log_path(), &original).unwrap();
        logger.append(AuditLogger::event(
            "synthetic actor".into(),
            AuditAction::Search,
            "new-host".into(),
            "OK",
        ));
        let bytes = fs::read(logger.log_path()).unwrap();
        assert!(bytes.starts_with(&original));
        assert_eq!(bytes[original.len()] == b'\n', !terminated);
        let page = logger.list(10, 0).unwrap();
        assert!(!page.incomplete);
        assert_eq!(page.total, 3);
        assert!(page.entries.iter().any(|e| e.target == "new-host"));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn append_boundary_check_fails_closed_on_missing_last_byte() {
    use std::io::Cursor;
    let mut empty = Cursor::new(Vec::<u8>::new());
    assert!(!append_needs_separator(&mut empty, 0).unwrap());
    assert!(append_needs_separator(&mut empty, 1)
        .unwrap_err()
        .to_string()
        .contains("AUDIT_APPEND_BOUNDARY_CHECK_FAILED"));
    assert!(empty.into_inner().is_empty());
}

#[test]
fn migration_reader_and_writer_io_errors_are_sanitized() {
    struct FailingReader {
        first: bool,
    }
    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.first {
                self.first = false;
                let bytes = b"one legacy\n";
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            } else {
                Err(std::io::Error::other("synthetic-private-reader-path"))
            }
        }
    }
    let mut output = Vec::new();
    let read_error = migration::write_lines(
        BufReader::new(FailingReader { first: true }),
        &mut output,
        synthetic_seal,
    )
    .unwrap_err()
    .to_string();
    assert!(read_error.contains("AUDIT_MIGRATION_READ_FAILED"));
    assert!(!read_error.contains("synthetic-private-reader-path"));
    assert_eq!(output, b"KMENC1:one legacy\n");
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("synthetic-private-writer-path"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let write_error = migration::write_lines(
        BufReader::new(&b"legacy\n"[..]),
        &mut FailingWriter,
        synthetic_seal,
    )
    .unwrap_err()
    .to_string();
    assert!(write_error.contains("AUDIT_MIGRATION_WRITE_FAILED"));
    assert!(!write_error.contains("synthetic-private-writer-path"));
}

fn history_event(ts: &str, target: &str) -> AuditEvent {
    AuditEvent {
        ts: ts.into(),
        actor: "synthetic actor".into(),
        action: AuditAction::Search,
        target: target.into(),
        flavor: None,
        code: "OK".into(),
        details: Some("fixture".into()),
    }
}

fn history_json_rows(events: &[AuditEvent], encrypt: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for event in events {
        let line = serde_json::to_string(event).unwrap();
        let line = if encrypt {
            secure::seal_text(&line).unwrap()
        } else {
            line
        };
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

#[test]
fn compact_history_matches_exact_lexical_sequence_order_and_offsets() {
    let dir = temp_dir("compact-history-order");
    let logger = AuditLogger::new(dir.clone());
    let oldest = [
        history_event("2026-12-31T12:00:00.000+03:00", "old-one"),
        history_event("2026-12-31T12:00:00.000+03:00", "old-tie"),
        history_event("2026-12-31T11:00:00.000+00:00", "old-utc"),
    ];
    let newer = [
        history_event("2026-12-31T12:00:00.000+03:00", "new-tie"),
        history_event("legacy-lexical-key", "legacy-key"),
    ];
    let live = [
        history_event("2026-12-31T12:00:00.000+03:00", "live-tie"),
        history_event("2026-12-31T13:00:00.000+05:00", "live-offset"),
    ];
    fs::write(
        dir.join("audit-2026-12-31-120000.log.gz"),
        gzip_member(&history_json_rows(&oldest, false)),
    )
    .unwrap();
    fs::write(
        dir.join("audit-2026-12-31-120001.log.gz"),
        gzip_member(&history_json_rows(&newer, true)),
    )
    .unwrap();
    fs::write(logger.log_path(), history_json_rows(&live, true)).unwrap();
    let mut expected: Vec<_> = oldest
        .iter()
        .chain(&newer)
        .chain(&live)
        .enumerate()
        .collect();
    expected.sort_by(|(seq_a, a), (seq_b, b)| b.ts.cmp(&a.ts).then(seq_b.cmp(seq_a)));
    for (limit, offset) in [(0, 0), (1, 0), (3, 2), (500, 0), (2, 6), (10, u32::MAX)] {
        let page = logger.list(limit, offset).unwrap();
        let ordered: Vec<_> = expected
            .iter()
            .skip(offset as usize)
            .take(limit.clamp(1, 500) as usize)
            .map(|(_, event)| *event)
            .collect();
        assert_eq!(page.total, expected.len());
        assert!(!page.incomplete);
        assert_eq!(
            serde_json::to_value(&page.entries).unwrap(),
            serde_json::to_value(ordered).unwrap()
        );
    }
    assert!(logger.cached_index().is_some());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_history_rebuilds_after_external_source_identity_change() {
    let dir = temp_dir("compact-history-source-change");
    let logger = AuditLogger::new(dir.clone());
    let old = history_event("2026-12-31T12:00:00.000+00:00", "old-host");
    fs::write(logger.log_path(), history_json_rows(&[old], false)).unwrap();
    assert_eq!(logger.list(10, 0).unwrap().entries[0].target, "old-host");
    let replacement = dir.join("replacement.tmp");
    let new = history_event("2026-12-31T12:00:01.000+00:00", "new-host");
    fs::write(&replacement, history_json_rows(&[new], false)).unwrap();
    fs::rename(&replacement, logger.log_path()).unwrap();
    let updated = logger.list(10, 0).unwrap();
    assert_eq!(updated.total, 1);
    assert_eq!(updated.entries[0].target, "new-host");
    assert!(!updated.incomplete);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_history_fingerprint_rejects_changed_row_even_with_same_metadata() {
    let dir = temp_dir("compact-history-fingerprint");
    let path = dir.join(LOG_FILE);
    let old = history_json_rows(
        &[history_event("2026-12-31T12:00:00.000+00:00", "old-host")],
        false,
    );
    let replacement = history_json_rows(
        &[history_event("2026-12-31T12:00:00.000+00:00", "new-host")],
        false,
    );
    assert_eq!(old.len(), replacement.len());
    fs::write(&path, &old).unwrap();
    let index = history::HistoryIndex::build(vec![path.clone()], false).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all(&replacement).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    drop(file);
    assert!(
        index.matches(&[path], false),
        "synthetic metadata deliberately restored"
    );
    assert!(matches!(
        index.page(10, 0),
        Err(history::HistoryError::Changed)
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_history_reads_all_gzip_members_and_flags_trailing_damage() {
    let dir = temp_dir("compact-history-gzip-members");
    let logger = AuditLogger::new(dir.clone());
    let archive_path = dir.join("audit-2026-12-31-120000.log.gz");
    let one = history_event("2026-12-31T12:00:00.000+00:00", "first-member");
    let two = history_event("2026-12-31T12:00:01.000+00:00", "second-member");
    let mut gzip = gzip_member(&history_json_rows(&[one], false));
    gzip.extend(gzip_member(&history_json_rows(&[two], false)));
    fs::write(&archive_path, &gzip).unwrap();
    let complete = logger.list(10, 0).unwrap();
    assert_eq!(complete.total, 2);
    assert!(!complete.incomplete);
    assert_eq!(complete.entries[0].target, "second-member");
    gzip.extend_from_slice(b"synthetic trailing garbage");
    fs::write(&archive_path, gzip).unwrap();
    let partial = logger.list(10, 0).unwrap();
    assert_eq!(partial.total, 2);
    assert!(partial.incomplete);
    assert_eq!(partial.entries[0].target, "second-member");
    assert!(logger.cached_index().is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_history_page_budget_never_silently_shortens_page_or_offsets() {
    let dir = temp_dir("compact-history-page-budget");
    let path = dir.join(LOG_FILE);
    let first = history_event("2026-12-31T12:00:00.000+00:00", "first-host");
    let second = history_event("2026-12-31T12:00:01.000+00:00", "second-host");
    let single = serde_json::to_vec(&first)
        .unwrap()
        .len()
        .max(serde_json::to_vec(&second).unwrap().len());
    fs::write(&path, history_json_rows(&[first, second], false)).unwrap();
    let index = history::HistoryIndex::build(vec![path], false).unwrap();
    let budget = 128 + 2 + single;
    let error = index.page_with_budget(2, 0, budget).unwrap_err();
    assert!(
        matches!(error, history::HistoryError::App(ref error) if error.to_string().contains("AUDIT_PAGE_TOO_LARGE"))
    );
    let first_page = index.page_with_budget(1, 0, budget).unwrap();
    let second_page = index.page_with_budget(1, 1, budget).unwrap();
    assert_eq!(first_page.total, 2);
    assert_eq!(second_page.total, 2);
    assert_eq!(first_page.entries[0].target, "second-host");
    assert_eq!(second_page.entries[0].target, "first-host");
    assert!(serde_json::to_vec(&first_page).unwrap().len() <= budget);
    let _ = fs::remove_dir_all(&dir);
}
