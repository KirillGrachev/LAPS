//! Connection setup and authentication (StartTLS/LDAPS, GSSAPI/SSPI).
//!
//! Authentication modes (in descending priority):
//! 1. **Integrated** - SASL GSSAPI under the current Windows session
//!    (Kerberos/NTLM via SSPI). No password is entered or stored: the
//!    engineer works under their own domain account, and read access to
//!    LAPS attributes is delegated to the support group on the AD side.
//! 2. **Simple bind** - the account entered on the login screen
//!    (DN/UPN/sAMAccountName + password from session memory).
//! 3. **Anonymous** - only if no account is set (modern domains forbid
//!    anonymous search; the error is classified in `errors.rs`).

use ldap3::{LdapConnAsync, LdapConnSettings};
use tracing::{debug, info, warn};
use url::Url;

use crate::error::AppError;

use super::errors::{auth_error_text, classify_error};
use super::model::{DirectoryCredentials, CONNECT_TIMEOUT, OPERATION_TIMEOUT};

pub(super) fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Parses the LDAP server URL into a `Url`: an `ldap://` or `ldaps://` scheme
/// with a non-empty host. Userinfo, query and fragment are deliberately not
/// rejected here: `validate_ldap_url` already rejects them on save, and this
/// must keep accepting whatever the pre-url-crate manual parsing accepted.
fn parse_ldap_url(raw: &str) -> Result<Url, AppError> {
    let trimmed = raw.trim();
    // Checked before parsing: the WHATWG parser silently strips \t\n\r,
    // so a post-parse check would never see them.
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Validation(
            "Адрес сервера содержит недопустимые символы".into(),
        ));
    }
    let url = Url::parse(trimmed).map_err(|_| {
        AppError::Validation("Адрес сервера должен начинаться с ldap:// или ldaps://".into())
    })?;
    if !matches!(url.scheme(), "ldap" | "ldaps") {
        return Err(AppError::Validation(
            "Адрес сервера должен начинаться с ldap:// или ldaps://".into(),
        ));
    }
    // An empty host parses successfully, but ldap3 cannot connect without one.
    if url.host_str().filter(|h| !h.is_empty()).is_none() {
        return Err(AppError::Validation(
            "В адресе LDAP-сервера не указан хост".into(),
        ));
    }
    Ok(url)
}

/// Prepared connection plan: normalized URL and the StartTLS decision.
///
/// The StartTLS decision is made by `TransportPlan`, not the caller: for
/// `ldap://` the extension is enabled automatically (otherwise the password
/// would travel in plaintext), for `ldaps://` it is not needed - the
/// transport is already encrypted. The `use_start_tls` config flag is not
/// read here: validation and config loading force it on for `ldap://`
/// (see `validate_request`, `store::load_from_disk`).
struct TransportPlan {
    url: String,
    start_tls: bool,
}

impl TransportPlan {
    fn new(raw_url: &str) -> Result<Self, AppError> {
        let url = parse_ldap_url(raw_url)?;
        let start_tls = url.scheme() == "ldap";
        // Defensive invariant: the plan is always encrypted (ldaps:// or ldap:// + StartTLS).
        if !is_secure_transport(url.as_str(), start_tls) {
            return Err(AppError::LdapInsecure(
                "Требуется защищенное соединение LDAP (LDAPS или StartTLS)".into(),
            ));
        }
        // `as_str()` lowercases the scheme (an old config.json may carry
        // `LDAP://DC1`) and keeps the rest of the URL untouched, matching
        // the previous manual parsing.
        Ok(Self {
            url: url.as_str().to_string(),
            start_tls,
        })
    }
}

/// Opens an LDAP connection with the given settings.
///
/// The connection driver must stay alive for the whole duration of LDAP work.
pub(super) async fn connect(
    credentials: &DirectoryCredentials<'_>,
) -> Result<ldap3::Ldap, AppError> {
    let plan = TransportPlan::new(credentials.ldap_url)?;

    let mut settings = LdapConnSettings::new().set_conn_timeout(CONNECT_TIMEOUT);
    if plan.start_tls {
        settings = settings.set_starttls(true);
    }
    if credentials.allow_invalid_tls {
        settings = settings.set_no_tls_verify(true);
    }

    let (conn, ldap) = LdapConnAsync::with_settings(settings, &plan.url)
        .await
        .map_err(|e| classify_error(credentials.ldap_url.trim(), &e))?;

    // ldap3's drive! macro logs the raw error Display, including remote
    // result text. Keep the driver alive with the same spawn semantics and
    // emit only an application-owned diagnostic code on failure.
    tokio::spawn(async move {
        if let Err(error) = conn.drive().await {
            warn!(
                code = classify_error("", &error).code(),
                "LDAP connection driver failed"
            );
        }
    });

    if plan.start_tls {
        info!("StartTLS включён (автоматически для ldap://)");
    }
    Ok(ldap)
}

/// Whether the transport is encrypted: `ldaps://` or `ldap://` + StartTLS.
fn is_secure_transport(url: &str, use_start_tls: bool) -> bool {
    match Url::parse(url.trim()) {
        Ok(parsed) => match parsed.scheme() {
            "ldaps" => true,
            "ldap" => use_start_tls,
            _ => false,
        },
        Err(_) => false,
    }
}

/// Extracts the host FQDN from an LDAP URL (needed for the `ldap/<fqdn>` SPN in GSSAPI).
///
/// Returns `None` if the URL cannot be parsed into a host: no scheme, empty
/// host, or userinfo (`user:pass@host`) - ldap3 does not support them, and
/// a GSSAPI bind under such an SPN is guaranteed to fail. Deliberately more
/// lenient than `parse_ldap_url` (any scheme, query/fragment allowed): the
/// caller must get `None`, not an error, for unusable addresses.
#[cfg(any(windows, test))]
pub(super) fn extract_host_fqdn(url: &str) -> Option<String> {
    let parsed = Url::parse(url.trim()).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    match parsed.host() {
        // The SPN must not carry the brackets an IPv6 host keeps in the URL.
        Some(url::Host::Ipv6(addr)) => Some(addr.to_string()),
        _ => {
            let host = parsed.host_str()?;
            (!host.is_empty()).then(|| host.to_string())
        }
    }
}

/// Only absence of both fields denotes an anonymous connection. Explicit
/// credentials that are incomplete must fail rather than skip authentication.
/// A password is an opaque string: never trim or normalize it.
fn simple_bind_credentials<'a>(
    bind_dn: Option<&'a str>,
    password: Option<&'a str>,
) -> Result<Option<(&'a str, &'a str)>, AppError> {
    match (bind_dn, password) {
        (None, None) => Ok(None),
        (Some(bind_dn), Some(password)) if !password.is_empty() => non_empty(bind_dn)
            .map(|name| Some((name, password)))
            .ok_or_else(|| AppError::Validation("Укажите учётную запись и пароль".into())),
        _ => Err(AppError::Validation(
            "Укажите учётную запись и пароль".into(),
        )),
    }
}

/// Authenticates the connection. Returns the bind duration in milliseconds.
///
/// On Windows - the Kerberos/NTLM ticket of the currently logged-in user (SSPI).
pub(super) async fn bind(
    ldap: &mut ldap3::Ldap,
    credentials: &DirectoryCredentials<'_>,
) -> Result<u64, AppError> {
    let started = std::time::Instant::now();

    if credentials.use_integrated_auth {
        #[cfg(windows)]
        {
            let fqdn = extract_host_fqdn(credentials.ldap_url).ok_or_else(|| {
                AppError::Validation(
                    "Не удалось определить имя хоста контроллера домена из адреса сервера".into(),
                )
            })?;
            debug!("LDAP: интегрированная аутентификация (GSSAPI/SSPI)");
            let result = ldap
                .with_timeout(OPERATION_TIMEOUT)
                .sasl_gssapi_bind(&fqdn)
                .await
                .map_err(|e| classify_error(credentials.ldap_url, &e))?;
            if result.rc != 0 {
                debug!(rc = result.rc, "LDAP integrated bind rejected");
                return Err(AppError::LdapAuth(auth_error_text(result.rc, &result.text)));
            }
            return Ok(started.elapsed().as_millis() as u64);
        }
        #[cfg(not(windows))]
        {
            let _ = ldap;
            return Err(AppError::Validation(
                "Аутентификация под текущей сессией Windows поддерживается только в Windows-сборке. \
                 Отключите её в настройках и укажите учётную запись с паролем."
                    .into(),
            ));
        }
    }

    let Some((bind_dn, password)) =
        simple_bind_credentials(credentials.bind_dn, credentials.password)?
    else {
        debug!("LDAP: анонимный bind");
        return Ok(0);
    };

    let result = ldap
        .with_timeout(OPERATION_TIMEOUT)
        .simple_bind(bind_dn, password)
        .await
        .map_err(|e| classify_error(credentials.ldap_url, &e))?;
    if result.rc != 0 {
        debug!(rc = result.rc, "LDAP simple bind rejected");
        return Err(AppError::LdapAuth(auth_error_text(result.rc, &result.text)));
    }
    let elapsed = started.elapsed().as_millis() as u64;
    debug!(elapsed_ms = elapsed, "LDAP: bind выполнен");
    Ok(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_bind_preserves_password_bytes_and_only_trims_account() {
        for password in ["  synthetic-secret  ", "   ", "\t\u{00a0}", "normal"] {
            assert_eq!(
                simple_bind_credentials(Some("  synthetic-user  "), Some(password)).unwrap(),
                Some(("synthetic-user", password))
            );
        }
    }

    #[test]
    fn simple_bind_rejects_incomplete_credentials_instead_of_skipping_bind() {
        assert_eq!(simple_bind_credentials(None, None).unwrap(), None);
        for (account, password) in [
            (Some("synthetic-user"), None),
            (None, Some("synthetic-secret")),
            (Some("synthetic-user"), Some("")),
            (Some("  "), Some("synthetic-secret")),
            (Some(""), None),
            (None, Some("")),
        ] {
            assert!(matches!(
                simple_bind_credentials(account, password),
                Err(AppError::Validation(_))
            ));
        }
    }

    #[test]
    fn requires_encrypted_transport_for_credentials() {
        assert!(is_secure_transport("ldaps://dc1.company.ru:636", false));
        assert!(is_secure_transport("ldaps://dc1.company.ru", true));
        assert!(is_secure_transport("ldap://dc1.company.ru", true));
        assert!(!is_secure_transport("ldap://dc1.company.ru", false));
        assert!(!is_secure_transport("ldap://dc1.company.ru:389", false));
    }

    #[test]
    fn extracts_host_fqdn_from_ldap_urls() {
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldaps://dc1.company.ru:636"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://10.0.0.5:389/"),
            Some("10.0.0.5".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru?x=1"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru#frag"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldaps://[fd00::dc1]:636"),
            Some("fd00::dc1".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://[fd00::dc1]"),
            Some("fd00::dc1".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://dc1.company.ru/DC=company,DC=ru"),
            Some("dc1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("LDAP://DC1.company.ru"),
            Some("DC1.company.ru".into())
        );
        assert_eq!(
            extract_host_fqdn("ldap://@dc1.company.ru"),
            Some("dc1.company.ru".into())
        );
    }

    #[test]
    fn extract_host_fqdn_rejects_unusable_authorities() {
        assert_eq!(extract_host_fqdn("ldap://user:pass@dc1.company.ru"), None);
        assert_eq!(extract_host_fqdn("ldap://"), None);
        assert_eq!(extract_host_fqdn("ldap://:389"), None);
        assert_eq!(extract_host_fqdn("dc1.company.ru"), None);
    }

    #[test]
    fn transport_plan_normalizes_scheme_and_start_tls() {
        let plan = TransportPlan::new("LDAP://DC1.company.ru").expect("валидный план");
        assert_eq!(plan.url, "ldap://DC1.company.ru");
        assert!(plan.start_tls);

        let plan = TransportPlan::new("  ldaps://DC1.company.ru:636  ").expect("валидный план");
        assert_eq!(plan.url, "ldaps://DC1.company.ru:636");
        assert!(!plan.start_tls);
    }

    #[test]
    fn transport_plan_rejects_non_ldap_scheme() {
        assert!(matches!(
            TransportPlan::new("https://dc1.company.ru"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            TransportPlan::new("dc1.company.ru"),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn transport_plan_rejects_missing_host() {
        for raw in ["ldap://", "ldap://:389"] {
            assert!(matches!(
                TransportPlan::new(raw),
                Err(AppError::Validation(_))
            ));
        }
    }

    #[test]
    fn transport_plan_rejects_embedded_whitespace() {
        assert!(matches!(
            TransportPlan::new("ldap://dc 1.company.ru"),
            Err(AppError::Validation(_))
        ));
    }
}
