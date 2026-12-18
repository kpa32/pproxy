//! Tiny static translation helper shared by the UI, injector and hook DLL.

use crate::Language;

/// Pick the message for `lang`. Both variants must be provided inline so the
/// compiler checks every localized string is present in both languages.
pub fn t(lang: Language, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::ZhCn => zh,
        Language::En => en,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_by_language() {
        assert_eq!(t(Language::ZhCn, "中文", "English"), "中文");
        assert_eq!(t(Language::En, "中文", "English"), "English");
        assert_eq!(Language::ZhCn.code(), "zh-CN");
        assert_eq!(Language::En.code(), "en");
    }
}
