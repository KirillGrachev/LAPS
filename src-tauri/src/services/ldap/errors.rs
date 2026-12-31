//! LDAP error classification: AD authentication failures, anonymous search,
//! network failures, attribute access denials. Message texts are hints for
//! the user (a support engineer), not raw protocol codes.

use ldap3::LdapError;

use crate::error::AppError;

/// LDAP operation result codes (RFC 4511 / MS-AD).
pub(super) const RC_OPERATIONS_ERROR: u32 = 1;
pub(super) const RC_INSUFFICIENT_ACCESS: u32 = 50;
pub(super) const RC_INVALID_CREDENTIALS: u32 = 49;
pub(super) const RC_UNAVAILABLE: u32 = 52;
pub(super) const RC_BUSY: u32 = 51;
pub(super) const RC_NO_SUCH_OBJECT: u32 = 32;

/// Markers in AD error texts: reason code and anonymous-search signs.
const AD_DATA_MARKER: &str = "data ";
const MARKER_BIND: &str = "bind";
const MARKER_DSID: &str = "DSID";

/// TLS/SSL error markers in transport failure texts.
const TLS_MARKERS: [&str; 3] = ["tls", "ssl", "certificate"];

fn is_tls_error(text: &str) -> bool {
    TLS_MARKERS
        .iter()
        .any(|marker| contains_ignore_ascii_case(text, marker))
}

/// Case-insensitive substring search for ASCII markers: no lowercase
/// allocation, equivalent to `to_lowercase().contains` for ASCII needles.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    needle.len() <= haystack.len()
        && haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Classification of a search/modifying operation result code.
///
/// The most common case in production domains: `rc=1` (operationsError) with
/// the text "a successful bind must be completed" - the server forbids
/// anonymous search. We turn it into a clear hint to fill in an account.
pub(super) fn classify_search_result(_url: &str, result: &ldap3::LdapResult) -> AppError {
    // Server diagnostic text, matched DN and referrals are untrusted. Only
    // numeric result codes and recognized markers cross the error boundary.
    tracing::debug!(rc = result.rc, "LDAP operation result");
    match result.rc {
        0 => return AppError::Internal("Получен неожиданный успешный код LDAP".into()),
        RC_INSUFFICIENT_ACCESS => {
            return AppError::PermissionDenied(
                "Недостаточно прав для операции (код LDAP 50). Уточните делегированные права чтения LAPS или сброса срока пароля у администратора."
                    .into(),
            );
        }
        RC_INVALID_CREDENTIALS => {
            return AppError::LdapAuth(auth_error_text(result.rc, &result.text));
        }
        RC_NO_SUCH_OBJECT => {
            return AppError::NotFound("Объект не найден в каталоге (код LDAP 32)".into());
        }
        RC_UNAVAILABLE | RC_BUSY => {
            return AppError::LdapUnreachable(format!(
                "Сервер LDAP недоступен или занят (код {})",
                result.rc
            ));
        }
        _ => {}
    }
    let mentions_bind = contains_ignore_ascii_case(&result.text, MARKER_BIND)
        || contains_ignore_ascii_case(&result.text, MARKER_DSID);
    if result.rc == RC_OPERATIONS_ERROR && mentions_bind {
        return AppError::LdapAuth(
            "Сервер требует аутентификацию для поиска (код LDAP 1). Проверьте учетную запись и права Active Directory."
                .into(),
        );
    }
    AppError::LdapProtocol(format!(
        "Операция завершилась ошибкой LDAP (код {})",
        result.rc
    ))
}

pub(super) fn classify_error(url: &str, error: &LdapError) -> AppError {
    match error {
        LdapError::Timeout { .. } => AppError::LdapTimeout,
        LdapError::Io { source } => classify_io_error(source),
        LdapError::UnknownScheme(_) | LdapError::UrlParsing { .. } => {
            AppError::Validation("Некорректный адрес LDAP-сервера".into())
        }
        LdapError::FilterParsing => AppError::Validation("Некорректный фильтр LDAP".into()),
        LdapError::NativeTLS { .. } => tls_failure(),
        LdapError::LdapResult { result } => classify_search_result(url, result),
        #[cfg(windows)]
        LdapError::GssapiOperationError(_) | LdapError::NoGssapiToken => {
            AppError::LdapAuth("Не удалось выполнить интегрированную аутентификацию".into())
        }
        _ => AppError::LdapProtocol("Сбой обмена с LDAP-сервером".into()),
    }
}

fn tls_failure() -> AppError {
    AppError::LdapTls("Не удалось установить защищенное соединение. Проверьте доверие к сертификату и настройки TLS.".into())
}

fn classify_io_error(io: &std::io::Error) -> AppError {
    // ldap3 can wrap a TLS handshake failure in an I/O error. Inspect its
    // text only for classification; never return it or log it.
    let diagnostic = zeroize::Zeroizing::new(io.to_string());
    if is_tls_error(diagnostic.as_str()) {
        return tls_failure();
    }
    use std::io::ErrorKind;
    match io.kind() {
        ErrorKind::TimedOut => AppError::LdapTimeout,
        ErrorKind::ConnectionRefused => AppError::LdapUnreachable(
            "Соединение отклонено. Проверьте доступность LDAP и порт (389 или 636).".into(),
        ),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            AppError::LdapUnreachable("Соединение было прервано".into())
        }
        _ => AppError::LdapUnreachable(
            "Не удалось установить или поддерживать соединение LDAP".into(),
        ),
    }
}

/// AD authentication failure reason codes (MS-AD, the `data <code>` field)
/// and their human-readable explanations.
const AD_AUTH_REASONS: [(&str, &str); 9] = [
    ("525", "пользователь не найден"),
    ("52e", "неверный логин или пароль"),
    ("530", "вход с текущей станции запрещён политикой"),
    ("531", "вход в это время запрещён политикой"),
    ("532", "срок действия пароля истёк"),
    ("533", "учётная запись отключена"),
    ("701", "срок действия учётной записи истёк"),
    ("773", "требуется смена пароля"),
    (
        "775",
        "учётная запись заблокирована (превышено число попыток входа)",
    ),
];

/// Human-readable explanation of an AD authentication failure.
///
/// AD returns a hexadecimal reason code in the error text
/// (`... data 52e, v4f7c`), which we turn into a clear message.
pub fn auth_error_text(rc: u32, text: &str) -> String {
    if rc != RC_INVALID_CREDENTIALS {
        return format!("Ошибка аутентификации LDAP (код {rc})");
    }
    extract_ad_data_code(text)
        .as_deref()
        .and_then(|code| AD_AUTH_REASONS.iter().find(|(known, _)| *known == code))
        .map_or_else(
            || "Сервер отклонил учетные данные (код LDAP 49)".to_string(),
            |(_, message)| message.to_string(),
        )
}

fn extract_ad_data_code(text: &str) -> Option<String> {
    let index = text.find(AD_DATA_MARKER)?;
    let rest = &text[index + AD_DATA_MARKER.len()..];
    // All supported AD reasons are exactly three hexadecimal digits. A
    // longer untrusted diagnostic token must not allocate a large string.
    let code: String = rest
        .chars()
        .take(4)
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    (code.len() == 3).then(|| code.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Non-49 codes go through the general format.
    fn explains_ad_auth_failures() {
        let text = "80090308: LdapErrText: AcceptSecurityContext error, data 52e, v4f7c";
        assert_eq!(auth_error_text(49, text), "неверный логин или пароль");

        let locked = "...data 775...";
        assert!(auth_error_text(49, locked).contains("заблокирована"));

        assert!(auth_error_text(50, "insufficient access").contains("50"));
    }

    #[test]
    fn extracts_hex_data_code() {
        assert_eq!(
            extract_ad_data_code("data 52e, v4f7c").as_deref(),
            Some("52e")
        );
        assert_eq!(extract_ad_data_code("no code here"), None);
    }

    #[test]
    fn classifies_anonymous_search_rejection() {
        let result = ldap3::LdapResult {
            rc: 1,
            matched: String::new(),
            text: "000004DC: LdapErr: DSID-0C090D21, comment: In order to perform this operation, \
                   a successful bind must be completed on the connection., data 0, v4f7c"
                .into(),
            refs: vec![],
            ctrls: vec![],
        };
        let err = classify_search_result("ldap://dc1", &result);
        match err {
            AppError::LdapAuth(message) => {
                assert!(message.contains("аутентификацию"), "{message}");
                assert!(message.contains("код LDAP 1"), "{message}");
            }
            other => panic!("ожидался LdapAuth, получен {other:?}"),
        }
    }

    #[test]
    /// A transport TLS failure is classified as LdapTls, a plain network
    /// failure as LdapUnreachable; the original diagnostic is never returned.
    fn classifies_io_tls_and_network_errors() {
        let tls_io = std::io::Error::other("invalid certificate: unknown ca");
        match classify_error("ldaps://dc1", &LdapError::Io { source: tls_io }) {
            AppError::LdapTls(text) => {
                assert!(text.contains("TLS"), "{text}");
                assert!(!text.contains("unknown ca"));
            }
            other => panic!("ожидался LdapTls, получен {other:?}"),
        }

        let net_io = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "отклонено");
        assert!(matches!(
            classify_error("ldap://dc1", &LdapError::Io { source: net_io }),
            AppError::LdapUnreachable(_)
        ));
    }

    #[test]
    fn classifies_insufficient_access_with_guidance() {
        let result = ldap3::LdapResult {
            rc: 50,
            matched: String::new(),
            text: "00002098: SecErr: DSID-03150BB9, problem 4003".into(),
            refs: vec![],
            ctrls: vec![],
        };
        match classify_search_result("ldap://dc1", &result) {
            AppError::PermissionDenied(message) => {
                assert!(message.contains("делегированные"), "{message}");
            }
            other => panic!("ожидался PermissionDenied, получен {other:?}"),
        }
    }

    #[test]
    fn remote_result_and_transport_diagnostics_never_cross_ipc() {
        let marker = "SYNTHETIC-PRIVATE-MARKER";
        let endpoint = "ldaps://SYNTHETIC-ENDPOINT.demo.test";
        for rc in [1, 4, 10, 32, 49, 50, 51, 52, 80] {
            let result = ldap3::LdapResult {
                rc,
                matched: format!("CN={marker},DC=demo,DC=test"),
                text: format!("bind denied: {marker}\n{endpoint}"),
                refs: vec![endpoint.into()],
                ctrls: vec![],
            };
            let error = classify_search_result(endpoint, &result);
            let encoded = serde_json::to_string(&error).unwrap();
            assert!(!encoded.contains(marker));
            assert!(!encoded.contains(endpoint));
            let wrapped = classify_error(endpoint, &LdapError::LdapResult { result });
            assert!(!serde_json::to_string(&wrapped).unwrap().contains(marker));
        }
        for error in [
            LdapError::Io {
                source: std::io::Error::other(format!("certificate: {marker}")),
            },
            LdapError::Io {
                source: std::io::Error::other(marker),
            },
            LdapError::UnknownScheme(marker.into()),
            LdapError::AdapterInit(marker.into()),
        ] {
            let encoded = serde_json::to_string(&classify_error(endpoint, &error)).unwrap();
            assert!(!encoded.contains(marker));
            assert!(!encoded.contains(endpoint));
        }
        for rc in [49, 50, 80] {
            assert!(!auth_error_text(rc, marker).contains(marker));
        }
        assert_eq!(extract_ad_data_code("data 52e, v1").as_deref(), Some("52e"));
        assert!(extract_ad_data_code("data 52eeeee").is_none());
    }
}
