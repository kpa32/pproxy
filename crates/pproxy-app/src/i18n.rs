//! Minimal two-language (zh-CN / English) UI localization helpers.

use pproxy_core::Language;

pub fn t(lang: Language, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::ZhCn => zh,
        Language::En => en,
    }
}

pub fn tf(lang: Language, zh: impl FnOnce() -> String, en: impl FnOnce() -> String) -> String {
    match lang {
        Language::ZhCn => zh(),
        Language::En => en(),
    }
}
