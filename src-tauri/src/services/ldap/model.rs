//! Типы LDAP-слоя: учётные данные подключения.

use std::fmt::{self, Debug};
use std::time::Duration;

/// Таймаут установки соединения (и StartTLS-рукопожатия).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Таймаут отдельной LDAP-операции (bind, поиск, modify, rootDSE).
/// `pub` - константа реэкспортируется из `ldap/mod.rs` для доменных модулей.
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Параметры подключения к каталогу организации.
///
/// Пароль - заимствованная строка: секрет живёт в `Zeroizing<String>`
/// у вызывающего кода и не клонируется без необходимости.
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

/// Ручная реализация `Debug`: поле `password` выводится как `<redacted>`,
/// остальные поля - как при `derive(Debug)`.
///
/// Цель - не раскрыть пароль в логи при `format!("{:?}", creds)` или
/// логировании структуры.
impl Debug for DirectoryCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryCredentials")
            .field("ldap_url", &self.ldap_url)
            .field("base_dn", &self.base_dn)
            .field("bind_dn", &self.bind_dn)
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

    #[test]
    /// Вывод `Debug` не содержит пароль: поле `password` скрыто как `<redacted>`.
    fn debug_output_does_not_contain_password() {
        let creds = DirectoryCredentials {
            ldap_url: "ldap://company.ru",
            base_dn: "DC=company,DC=ru",
            bind_dn: Some("CN=service,OU=Admins,DC=company,DC=ru"),
            password: Some("secret-password"),
            use_start_tls: true,
            allow_invalid_tls: false,
            use_integrated_auth: false,
        };
        let formatted = format!("{:?}", creds);
        assert!(!formatted.contains("secret-password"));
        assert!(formatted.contains("<redacted>"));
    }
}
