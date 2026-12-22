//! Lightweight zero-allocation Russian / English localization for Rivetwall UI.
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Ru,
    En,
}

static ACTIVE_LANG: AtomicU8 = AtomicU8::new(0); // 0 = Ru, 1 = En

/// Resolves `"system" | "ru" | "en"` into a concrete [`Lang`].
pub fn resolve(setting: &str) -> Lang {
    match setting.trim().to_ascii_lowercase().as_str() {
        "en" | "english" => Lang::En,
        "ru" | "russian" => Lang::Ru,
        _ => {
            if rivet_windows::desktop::system_is_russian() {
                Lang::Ru
            } else {
                Lang::En
            }
        }
    }
}

/// Applies the active UI language globally (and syncs the system tray language).
pub fn set_lang(lang: Lang) {
    ACTIVE_LANG.store(usize::from(lang == Lang::En) as u8, Ordering::Relaxed);
    rivet_windows::tray::set_english(lang == Lang::En);
}

#[cfg(test)]
#[inline]
pub fn current() -> Lang {
    if ACTIVE_LANG.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Ru
    }
}

#[inline]
pub fn is_en() -> bool {
    ACTIVE_LANG.load(Ordering::Relaxed) == 1
}

/// Picks either the Russian or English static string for the current UI language.
#[inline]
pub fn t(ru: &'static str, en: &'static str) -> &'static str {
    if is_en() { en } else { ru }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_explicit_languages() {
        assert_eq!(resolve("en"), Lang::En);
        assert_eq!(resolve("English"), Lang::En);
        assert_eq!(resolve("ru"), Lang::Ru);
        assert_eq!(resolve("Russian"), Lang::Ru);
    }

    #[test]
    fn t_switches_between_ru_and_en() {
        let prev = current();
        set_lang(Lang::Ru);
        assert_eq!(t("Приложения", "Apps"), "Приложения");
        set_lang(Lang::En);
        assert_eq!(t("Приложения", "Apps"), "Apps");
        set_lang(prev);
    }
}
