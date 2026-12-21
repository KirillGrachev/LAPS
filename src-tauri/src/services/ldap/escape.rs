//! Экранирование значений LDAP-фильтров (RFC 4515, §3).
//!
//! Любой пользовательский ввод (имя компьютера, FQDN), попадающий в фильтр
//! поиска, обязан быть экранирован: символы `* ( ) \ NUL` меняют смысл
//! фильтра и позволяют устроить LDAP-инъекцию (например, `*)(|(cn=*`
//! превращает точечный поиск в дамп каталога).
//!
//! В дополнение к экранированию вызывающий код валидирует сам набор
//! допустимых символов имени - это второй эшелон защиты.

/// Экранирует значение для подстановки в LDAP-фильтр.
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 4);
    escape_filter_value_into(value, &mut out);
    out
}

/// Экранирует значение в уже выделенный буфер `out` без реаллокации.
pub fn escape_filter_value_into(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            '/' => out.push_str("\\2f"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{escape_filter_value, escape_filter_value_into};

    #[test]
    /// `|` по RFC 4515 не экранируется: внутри значения ассерции он
    /// литерален (парсер значения завершает только незакрытая `)`).
    fn escapes_rfc4515_specials() {
        assert_eq!(escape_filter_value("ws01"), "ws01");
        assert_eq!(escape_filter_value("KMA-W01"), "KMA-W01");
        assert_eq!(escape_filter_value("*)(|(cn=*"), "\\2a\\29\\28|\\28cn=\\2a");
        assert_eq!(escape_filter_value("a\\b"), "a\\5cb");
        assert_eq!(escape_filter_value("host/pc"), "host\\2fpc");
        assert_eq!(escape_filter_value("nul\0here"), "nul\\00here");
    }

    #[test]
    /// После экранирования «сырых» звёздочек не остаётся: все - за \2a.
    /// Не остаётся и сырых `(`, `)`, `\`, NUL: `\` допустим только как
    /// префикс шестнадцатеричной последовательности `\NN`.
    fn escaped_value_has_no_unescaped_wildcards() {
        let escaped = escape_filter_value("ws*01(x)");
        let raw: Vec<char> = escaped.chars().collect();
        for (i, ch) in raw.iter().enumerate() {
            if *ch == '*' || *ch == '(' || *ch == ')' || *ch == '\0' {
                panic!("неэкранированный символ на позиции {i}: {escaped}");
            }
            if *ch == '\\' {
                let next = raw.get(i + 1).copied().unwrap_or('\0');
                let after = raw.get(i + 2).copied().unwrap_or('\0');
                if !next.is_ascii_hexdigit() || !after.is_ascii_hexdigit() {
                    panic!("неэкранированный обратный слэш на позиции {i}: {escaped}");
                }
            }
        }
    }

    #[test]
    /// escape_filter_value_into даёт тот же результат, что
    /// escape_filter_value, и работает на буфере с предварительным
    /// резервом и на буфере с уже содержимым.
    fn escape_filter_value_into_matches_escape_filter_value() {
        let mut out = String::with_capacity(32);
        escape_filter_value_into("*)(|(cn=*", &mut out);
        assert_eq!(out, escape_filter_value("*)(|(cn=*"));
        assert_eq!(out, "\\2a\\29\\28|\\28cn=\\2a");

        out.clear();
        escape_filter_value_into("a\\b", &mut out);
        assert_eq!(out, escape_filter_value("a\\b"));
        assert_eq!(out, "a\\5cb");

        out.clear();
        out.push_str("pre-");
        escape_filter_value_into("nul\0here", &mut out);
        assert_eq!(out, "pre-nul\\00here");
    }
}
