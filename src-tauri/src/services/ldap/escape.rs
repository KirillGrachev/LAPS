//! Escaping of LDAP filter values (RFC 4515, §3).
//!
//! Any user input (computer name, FQDN) entering a search filter must be
//! escaped: the characters `* ( ) \ NUL` change the filter's meaning and
//! enable LDAP injection (e.g. `*)(|(cn=*` turns a targeted lookup into
//! a full directory dump).
//!
//! In addition to escaping, the calling code validates the allowed character
//! set of the name itself - this is a second layer of defense.

/// Escapes a value for embedding into an LDAP filter.
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 4);
    escape_filter_value_into(value, &mut out);
    out
}

/// Escapes the value into the already allocated `out` buffer without reallocation.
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
    /// `|` is not escaped per RFC 4515: inside an assertion value it is
    /// literal (the value parser ends only at an unescaped `)`).
    fn escapes_rfc4515_specials() {
        assert_eq!(escape_filter_value("ws01"), "ws01");
        assert_eq!(escape_filter_value("KMA-W01"), "KMA-W01");
        assert_eq!(escape_filter_value("*)(|(cn=*"), "\\2a\\29\\28|\\28cn=\\2a");
        assert_eq!(escape_filter_value("a\\b"), "a\\5cb");
        assert_eq!(escape_filter_value("host/pc"), "host\\2fpc");
        assert_eq!(escape_filter_value("nul\0here"), "nul\\00here");
    }

    #[test]
    /// After escaping no raw wildcards remain: all become \2a.
    /// Raw `(`, `)`, `\` and NUL are gone too: `\` may only appear as the
    /// prefix of a hex sequence `\NN`.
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
    /// escape_filter_value_into gives the same result as
    /// escape_filter_value and works both on a pre-reserved buffer and on
    /// a buffer with existing content.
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
