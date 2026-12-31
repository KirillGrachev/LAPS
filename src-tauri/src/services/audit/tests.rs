use super::*;
#[cfg(windows)]
use std::io::Read;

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

    let result = AuditLogger::write_migrated_lines_with(reader, &mut writer, broken);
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

    assert!(logger.cached_events().is_none(), "кэш пуст до первого list");
    let cold = logger.list(3, 0).expect("страница");
    assert!(logger.cached_events().is_some(), "кэш заполнен первым list");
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
    assert!(logger.cached_events().is_none(), "append сбросил кэш");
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
    assert!(logger.cached_events().is_some());

    logger.archive_previous_run();
    assert!(logger.cached_events().is_none(), "архивация сбросила кэш");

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
    assert!(logger.cached_events().is_none());
    let older = logger.list(1, 1).unwrap();
    assert_eq!(older.entries[0].target, "OLD");

    // Repair the synthetic test media; partial history must not be cached.
    fs::write(logger.log_path(), format!("{first}\n{last}\n")).unwrap();
    let repaired = logger.list(2, 0).unwrap();
    assert!(!repaired.incomplete);
    assert_eq!(repaired.total, 2);
    assert!(logger.cached_events().is_some());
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
    assert!(logger.cached_events().is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_names_keep_current_and_legacy_timestamp_formats() {
    for name in [
        "audit-2026-12-31-123456.log.gz",
        "audit-2026-12-31-123456-123.log.gz",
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
    assert!(logger.cached_events().is_none());
    fs::remove_file(invalid).unwrap();
    let repaired = logger.list(10, 0).unwrap();
    assert!(!repaired.incomplete);
    assert_eq!(repaired.total, 1);
    assert!(logger.cached_events().is_some());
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
