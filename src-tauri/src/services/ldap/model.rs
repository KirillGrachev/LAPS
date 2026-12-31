//! LDAP layer types: connection credentials.

use std::fmt::{self, Debug};
use std::time::Duration;

use crate::error::AppError;
use url::Url;

/// Connection establishment timeout (including the StartTLS handshake).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for a single LDAP operation (bind, search, modify, rootDSE).
/// `pub` - the constant is re-exported from `ldap/mod.rs` for domain modules.
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Parameters for connecting to the organization directory.
///
/// The `'a` lifetime is deliberate borrowing: the secret lives in a
/// `Zeroizing<String>` owned by the caller and is never cloned
/// unnecessarily, so the fields are borrowed strings, not owned `String`s.
/// The password is never copied: it stays owned by the caller for the whole
/// lifetime `'a`.
#[derive(Clone)]
pub struct DirectoryCredentials<'a> {
    pub ldap_url: &'a str,
    pub base_dn: &'a str,
    pub bind_dn: Option<&'a str>,
    pub password: Option<&'a str>,
    pub use_start_tls: bool,
    pub allow_invalid_tls: bool,
    pub use_integrated_auth: bool,
}

/// The `url` crate does not distinguish "no userinfo" from "empty userinfo":
/// `ldap://@dc1` parses with an empty username and passes a username-only
/// check. This helper catches any explicit `@` in the authority segment.
fn authority_has_at(raw: &str) -> bool {
    match raw.find("://") {
        Some(i) => {
            let rest = &raw[i + 3..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            rest[..end].contains('@')
        }
        None => false,
    }
}

impl<'a> DirectoryCredentials<'a> {
    /// Validating constructor: checks the directory address and normalizes
    /// the parameters. An empty `base_dn` is allowed (search across the
    /// whole directory).
    ///
    /// For `ldap://` StartTLS is forced on: sending credentials over an
    /// unencrypted connection is unacceptable.
    pub fn new(
        ldap_url: &'a str,
        base_dn: &'a str,
        bind_dn: Option<&'a str>,
        password: Option<&'a str>,
        use_start_tls: bool,
        allow_invalid_tls: bool,
        use_integrated_auth: bool,
    ) -> Result<Self, AppError> {
        let url_str = ldap_url.trim();
        let url = Url::parse(url_str).map_err(|_| {
            AppError::Validation(
                "Адрес LDAP-сервера должен начинаться с ldap:// или ldaps://".into(),
            )
        })?;

        let is_secure = match url.scheme() {
            "ldaps" => true,
            "ldap" => false,
            _ => {
                return Err(AppError::Validation(
                    "Адрес LDAP-сервера должен начинаться с ldap:// или ldaps://".into(),
                ));
            }
        };

        // For non-special schemes an empty host parses successfully, so the
        // emptiness check is mandatory.
        if url.host_str().filter(|h| !h.is_empty()).is_none() {
            return Err(AppError::Validation(
                "В адресе LDAP-сервера не указан хост".into(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() || authority_has_at(url_str) {
            return Err(AppError::Validation(
                "Адрес LDAP-сервера не должен содержать логин и пароль (userinfo)".into(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(AppError::Validation(
                "Адрес LDAP-сервера не должен содержать query или fragment".into(),
            ));
        }

        // Plaintext ldap:// is always encrypted via StartTLS; for ldaps://
        // the connection is already protected, the flag stays as passed.
        let effective_start_tls = if is_secure { use_start_tls } else { true };

        Ok(Self {
            ldap_url: url_str,
            base_dn,
            bind_dn,
            password,
            use_start_tls: effective_start_tls,
            allow_invalid_tls,
            use_integrated_auth,
        })
    }
}

/// Manual `Debug` implementation: the `password` field prints as
/// `<redacted>`, other fields as with `derive(Debug)`.
///
/// The goal is to keep the password out of logs when `format!("{:?}", creds)`
/// is called or the struct is logged.
impl Debug for DirectoryCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryCredentials")
            .field("ldap_url", &"<redacted>")
            .field("base_dn", &"<redacted>")
            .field("bind_dn_present", &self.bind_dn.is_some())
            .field("password", &"<redacted>")
            .field("use_start_tls", &self.use_start_tls)
            .field("allow_invalid_tls", &self.allow_invalid_tls)
            .field("use_integrated_auth", &self.use_integrated_auth)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::DirectoryCredentials;
    use crate::error::AppError;

    #[test]
    /// `Debug` output does not contain the password: the `password` field is hidden as `<redacted>`.
    fn debug_output_does_not_contain_password() {
        let creds = DirectoryCredentials::new(
            "ldap://company.ru",
            "DC=company,DC=ru",
            Some("CN=service,OU=Admins,DC=company,DC=ru"),
            Some("secret-password"),
            false,
            false,
            false,
        )
        .expect("валидный адрес");
        let formatted = format!("{:?}", creds);
        assert!(!formatted.contains("secret-password"));
        assert!(!formatted.contains("company.ru"));
        assert!(!formatted.contains("DC=company"));
        assert!(!formatted.contains("CN=service"));
        assert!(formatted.contains("<redacted>"));
    }

    #[test]
    /// Valid ldap:// and ldaps:// are accepted; ldap:// forces StartTLS.
    fn accepts_valid_urls_and_forces_start_tls_for_ldap() {
        let plain = DirectoryCredentials::new(
            "ldap://company.ru",
            "DC=company,DC=ru",
            None,
            None,
            false, // StartTLS disabled by the caller
            false,
            false,
        )
        .expect("валидный ldap://");
        assert!(
            plain.use_start_tls,
            "ldap:// обязан шифроваться через StartTLS"
        );
        assert_eq!(plain.ldap_url, "ldap://company.ru");

        let secure = DirectoryCredentials::new(
            "ldaps://company.ru:636",
            "",
            None,
            None,
            false,
            false,
            false,
        )
        .expect("валидный ldaps://");
        assert!(
            !secure.use_start_tls,
            "ldaps:// не требует отдельного StartTLS"
        );
        assert_eq!(secure.base_dn, "", "пустой base_dn допустим");
    }

    #[test]
    /// An address with userinfo is rejected.
    fn rejects_userinfo() {
        let err = DirectoryCredentials::new(
            "ldap://user:pass@company.ru",
            "DC=company,DC=ru",
            None,
            None,
            false,
            false,
            false,
        )
        .expect_err("userinfo запрещён");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    #[test]
    /// An address with empty userinfo (`@` with no username) is rejected.
    fn rejects_empty_userinfo() {
        for raw in ["ldap://@company.ru", "ldaps://@company.ru"] {
            let err =
                DirectoryCredentials::new(raw, "DC=company,DC=ru", None, None, false, false, false)
                    .expect_err("empty userinfo запрещён");
            assert!(matches!(err, AppError::Validation(_)), "{raw:?} -> {err:?}");
        }
    }

    #[test]
    /// An address with a query is rejected.
    fn rejects_query() {
        let err = DirectoryCredentials::new(
            "ldap://company.ru?mode=bind",
            "DC=company,DC=ru",
            None,
            None,
            false,
            false,
            false,
        )
        .expect_err("query запрещён");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    #[test]
    /// An address with a fragment is rejected.
    fn rejects_fragment() {
        let err = DirectoryCredentials::new(
            "ldap://company.ru#fragment",
            "DC=company,DC=ru",
            None,
            None,
            false,
            false,
            false,
        )
        .expect_err("fragment запрещён");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    #[test]
    /// An empty host and a bad scheme are rejected.
    fn rejects_empty_host_and_bad_scheme() {
        let no_host = DirectoryCredentials::new(
            "ldap://",
            "DC=company,DC=ru",
            None,
            None,
            false,
            false,
            false,
        )
        .expect_err("пустой хост");
        assert!(matches!(no_host, AppError::Validation(_)), "{no_host:?}");

        let bad_scheme = DirectoryCredentials::new(
            "http://company.ru",
            "DC=company,DC=ru",
            None,
            None,
            false,
            false,
            false,
        )
        .expect_err("не-LDAP схема");
        assert!(
            matches!(bad_scheme, AppError::Validation(_)),
            "{bad_scheme:?}"
        );
    }
}
