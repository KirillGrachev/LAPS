//! LAPS password expiration management (reset/extend).
//!
//! The mechanism is the same for both LAPS generations: the agent on the
//! machine compares the expiration time with the current time at each policy
//! application and generates a new password once the time is reached. So:
//! * **"Reset now"** - write the **current** FILETIME into the attribute
//!   (behavior of the Microsoft cmdlet `Set-LapsADPasswordExpirationTime`
//!   without `-WhenEffective`: the time is reached immediately). The attribute
//!   must not be deleted: the agent is not required to treat a missing value
//!   as "expired", and some domain controllers forbid deletion;
//! * **"Extend/change expiration"** - write a new FILETIME into the attribute.
//!
//! Attributes we can write:
//! * legacy LAPS - `ms-Mcs-AdmPwdExpirationTime`;
//! * Windows LAPS - `msLAPS-PasswordExpirationTime`.
//!
//! In a mixed domain (both present) both are updated so agents of any
//! generation see a consistent value.
//!
//! Rights: the operation requires the delegated permission
//! "Reset msLAPS password expiration" (Windows LAPS) or Write on
//! `ms-Mcs-AdmPwdExpirationTime` (legacy). AD denial (rc=50) is converted
//! into [`AppError::PermissionDenied`] with instructions for the domain admin.

use std::collections::HashSet;

use ldap3::Mod;

use crate::error::AppError;

use super::model::LapsInfo;
use super::time;

/// Expiration rotation mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationMode {
    /// Immediate reset: the current moment is written into the attribute, so
    /// the expiration is already reached. The agent generates a new password
    /// at the next policy application.
    Now,
    /// A specific date (naive local string
    /// `YYYY-MM-DDTHH:MM[:SS]` from the UI datetime picker).
    At(String),
}

/// Upper sanity bound for a user-chosen date: +10 years.
const MAX_FUTURE_YEARS: i64 = 10;

/// LDAP names of the expiration attributes in the case the server expects
/// (canonical schema names).
const WRITABLE_WIN_EXPIRATION: &str = "msLAPS-PasswordExpirationTime";
const WRITABLE_LEGACY_EXPIRATION: &str = "ms-Mcs-AdmPwdExpirationTime";

/// Builds the modification set for reset/extend based on the current state
/// of the object (which expiration attributes are physically present).
/// Source of truth - the `rotation_possible` flag from the parser (computed
/// from the actual presence of expiration attributes).
/// Sanity bound: not before year 2000 and not later than +10 years.
pub fn build_rotation_mods(
    info: &LapsInfo,
    mode: &RotationMode,
) -> Result<Vec<Mod<String>>, AppError> {
    build_rotation_mods_with(info, mode, time::parse_local_naive_to_filetime)
}

fn build_rotation_mods_with(
    info: &LapsInfo,
    mode: &RotationMode,
    mut resolve_date: impl FnMut(&str) -> Option<i64>,
) -> Result<Vec<Mod<String>>, AppError> {
    if !info.rotation_possible {
        return Err(AppError::NoLapsData(
            "На объекте компьютера нет атрибута срока истечения LAPS \
             (msLAPS-PasswordExpirationTime / ms-Mcs-AdmPwdExpirationTime). \
             Сброс срока невозможен: компьютер не управляется LAPS или атрибуты не видны \
             вашей учётной записи."
                .into(),
        ));
    }
    let targets = rotation_targets(info);
    if targets.is_empty() {
        return Err(AppError::NoLapsData(
            "Не удалось определить, каким поколением LAPS управляется компьютер: \
             атрибуты срока истечения отсутствуют или не видны."
                .into(),
        ));
    }

    let mods = match mode {
        // Reset means "expiration is now", not deleting the attribute:
        // this is exactly how Set-LapsADPasswordExpirationTime works without
        // -WhenEffective. The agent sees an expired time at the next cycle.
        RotationMode::Now => replace_targets(targets, time::now_filetime()),
        RotationMode::At(local) => {
            let filetime = resolve_date(local).ok_or_else(|| {
                AppError::Validation(format!(
                    "Некорректная дата/время: {local:?}; ожидается формат ГГГГ-ММ-ДДTЧЧ:ММ"
                ))
            })?;
            let now = time::now_filetime();
            let min = resolve_date("2000-01-01T00:00");
            let max = now + MAX_FUTURE_YEARS * 366 * 24 * 3600 * 10_000_000;
            if min.is_none_or(|minimum| filetime < minimum) || filetime > max {
                return Err(AppError::Validation(
                    "Дата вне допустимого диапазона (2000 год .. +10 лет от сегодня)".into(),
                ));
            }
            replace_targets(targets, filetime)
        }
    };
    Ok(mods)
}

/// `Replace` modifications with the same FILETIME for all target attributes.
fn replace_targets(targets: Vec<&'static str>, filetime: i64) -> Vec<Mod<String>> {
    let value = filetime.to_string();
    targets
        .into_iter()
        .map(|attr| Mod::Replace(attr.to_string(), HashSet::from([value.clone()])))
        .collect()
}

/// Decides which attributes to write based on the actual presence of the
/// expiration attributes on the object.
fn rotation_targets(info: &LapsInfo) -> Vec<&'static str> {
    let mut targets: Vec<&'static str> = Vec::new();
    if info.win_expiration_present {
        targets.push(WRITABLE_WIN_EXPIRATION);
    }
    if info.legacy_expiration_present {
        targets.push(WRITABLE_LEGACY_EXPIRATION);
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::laps::model::LapsFlavor;

    fn info(
        flavor: LapsFlavor,
        legacy: bool,
        plain: bool,
        encrypted: bool,
        rotation: bool,
    ) -> LapsInfo {
        LapsInfo {
            dn: "CN=WS01,DC=company,DC=ru".into(),
            computer_name: "WS01".into(),
            dns_host_name: None,
            operating_system: None,
            flavor,
            account_name: None,
            password: None,
            updated_at: None,
            expires_at: Some("2026-10-07T12:00:00+03:00".into()),
            legacy_present: legacy,
            windows_plain_present: plain,
            encrypted_present: encrypted,
            rotation_possible: rotation,
            decrypted: false,
            decrypt_method: None,
            decrypt_error: None,
            win_expiration_present: rotation && (plain || encrypted),
            legacy_expiration_present: rotation && legacy,
        }
    }

    #[test]
    /// "Reset now" - Replace with the current FILETIME, not Delete:
    /// a missing attribute does not mean "expired".
    fn now_mode_writes_current_filetime() {
        let before = time::now_filetime();
        let mods = build_rotation_mods(
            &info(LapsFlavor::WindowsPlain, false, true, false, true),
            &RotationMode::Now,
        )
        .expect("модификации");
        assert_eq!(mods.len(), 1);
        match &mods[0] {
            Mod::Replace(attr, values) => {
                assert_eq!(attr, "msLAPS-PasswordExpirationTime");
                let value = values.iter().next().expect("одно значение");
                let ft: i64 = value.parse().expect("число");
                assert!(ft >= before, "{ft} < {before}");
                assert!(ft <= time::now_filetime(), "{ft} в будущем");
            }
            other => panic!("ожидался Replace, получен {other:?}"),
        }
    }

    #[test]
    fn mixed_domain_updates_both_families() {
        let mods = build_rotation_mods(
            &info(LapsFlavor::WindowsPlain, true, true, false, true),
            &RotationMode::Now,
        )
        .expect("модификации");
        assert_eq!(mods.len(), 2);
    }

    #[test]
    /// Future date: FILETIME greater than the current one and equal to
    /// the direct conversion of the same string.
    fn at_mode_writes_filetime() {
        let mods = build_rotation_mods(
            &info(LapsFlavor::Legacy, true, false, false, true),
            &RotationMode::At("2030-01-15T09:30".into()),
        )
        .expect("модификации");
        assert_eq!(mods.len(), 1);
        match &mods[0] {
            Mod::Replace(attr, values) => {
                assert_eq!(attr, "ms-Mcs-AdmPwdExpirationTime");
                let value = values.iter().next().expect("одно значение");
                let ft: i64 = value.parse().expect("число");
                assert!(ft > time::now_filetime(), "{ft}");
                assert_eq!(
                    ft,
                    time::parse_local_naive_to_filetime("2030-01-15T09:30").unwrap()
                );
            }
            other => panic!("ожидался Replace, получен {other:?}"),
        }
    }

    #[test]
    fn rejects_broken_or_absurd_dates() {
        let base = info(LapsFlavor::WindowsPlain, false, true, false, true);
        assert!(matches!(
            build_rotation_mods(&base, &RotationMode::At("не дата".into())),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            build_rotation_mods(&base, &RotationMode::At("2999-01-01T00:00".into())),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn unresolved_date_or_minimum_never_produces_modifications() {
        let base = info(LapsFlavor::WindowsPlain, false, true, false, true);
        let mode = RotationMode::At("2026-03-29T02:30".into());
        assert!(matches!(
            build_rotation_mods_with(&base, &mode, |_| None),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            build_rotation_mods_with(&base, &mode, |date| {
                (date != "2000-01-01T00:00").then_some(time::now_filetime())
            }),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn refuses_when_rotation_not_possible() {
        let base = info(LapsFlavor::None, false, false, false, false);
        assert!(matches!(
            build_rotation_mods(&base, &RotationMode::Now),
            Err(AppError::NoLapsData(_))
        ));
    }
}
