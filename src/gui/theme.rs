use gpui::{Hsla, rgb, rgba};

#[derive(Clone, Copy)]
pub struct Theme {
    /// Translucent sidebar & titlebar chrome over macOS `WindowBackgroundAppearance::Blurred`
    pub chrome_bg: Hsla,
    /// Slightly denser translucent workspace canvas so data stays crisp over vibrancy
    pub canvas_bg: Hsla,
    /// Subtle tint for interactive rows / inline bands (no heavy card chrome)
    pub row_hover: Hsla,
    pub row_active: Hsla,
    pub subtle_fill: Hsla,
    /// Crisp 1px translucent hairlines
    pub hairline: Hsla,
    pub hairline_strong: Hsla,

    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,

    pub emerald: Hsla,
    pub emerald_soft: Hsla,
    pub cyan: Hsla,
    pub cyan_soft: Hsla,
    pub amber: Hsla,
    pub crimson: Hsla,
    pub crimson_soft: Hsla,
    pub violet: Hsla,
    pub slate: Hsla,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            chrome_bg: rgba(0x0B0E149E).into(),
            canvas_bg: rgba(0x0D1117E6).into(),
            row_hover: rgba(0xFFFFFF0B).into(),
            row_active: rgba(0xFFFFFF14).into(),
            subtle_fill: rgba(0xFFFFFF07).into(),
            hairline: rgba(0xFFFFFF12).into(),
            hairline_strong: rgba(0xFFFFFF22).into(),

            text_primary: rgb(0xEEF3F8).into(),
            text_secondary: rgb(0x9FB0C4).into(),
            text_muted: rgb(0x647488).into(),

            emerald: rgb(0x34D399).into(),
            emerald_soft: rgba(0x34D3991F).into(),
            cyan: rgb(0x38BDF8).into(),
            cyan_soft: rgba(0x38BDF81F).into(),
            amber: rgb(0xF59E0B).into(),
            crimson: rgb(0xFB7185).into(),
            crimson_soft: rgba(0xFB718522).into(),
            violet: rgb(0xA78BFA).into(),
            slate: rgb(0x64748B).into(),
        }
    }
}
