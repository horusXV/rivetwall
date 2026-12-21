//! Complete dynamic Dark & Light theme palette and tactile UI primitives for Rivetwall.
use gpui::{App, FontWeight, IntoElement, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_component::{Icon, Sizable, Theme, ThemeMode};
use gpui_kit_assets::IconName as I;

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub dark: bool,
    // Surfaces
    pub canvas: u32,
    pub sidebar: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub hover: u32,
    pub selected: u32,
    pub selected_hover: u32,
    pub segment_bg: u32,
    pub overlay_scrim: u32,
    // Borders
    pub border: u32,
    pub border_subtle: u32,
    pub border_strong: u32,
    // Typography
    pub text: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    // Primary accent
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_soft: u32,
    pub accent_border: u32,
    pub accent_fg: u32,
    // Semantic
    pub green: u32,
    pub green_soft: u32,
    pub green_border: u32,
    pub red: u32,
    pub red_soft: u32,
    pub red_border: u32,
    pub amber: u32,
    pub amber_soft: u32,
    pub amber_border: u32,
    // Switch
    pub switch_off: u32,
    pub switch_knob: u32,
}

fn mix(a: u32, b: u32, percent: u32) -> u32 {
    [0, 8, 16]
        .into_iter()
        .map(|shift| {
            (((a >> shift & 255) * (100 - percent) + (b >> shift & 255) * percent) / 100) << shift
        })
        .sum()
}
fn luminance(color: u32) -> f32 {
    let channel = |shift: u32| {
        let v = ((color >> shift) & 255) as f32 / 255.;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
}
impl Palette {
    pub fn resolve(
        settings: &rivet_core::AppSettings,
        system: rivet_windows::desktop::Personalization,
    ) -> Self {
        let dark = if settings.system_theme {
            system.dark.unwrap_or(settings.dark_theme)
        } else {
            settings.dark_theme
        };
        let mut p = Self::for_mode(dark);
        let accent = if settings.system_accent {
            system.accent.or(settings.accent_rgb)
        } else {
            settings.accent_rgb
        };
        if let Some(color) = accent {
            let color = color & 0xffffff;
            let mut visible = color;
            let surface = luminance(p.surface);
            for step in 0..=20 {
                visible = mix(color, p.text, step * 5);
                let y = luminance(visible);
                if (surface.max(y) + 0.05) / (surface.min(y) + 0.05) >= 4.5 {
                    break;
                }
            }
            if luminance(visible) > 0.179 && luminance(visible) <= 0.42 {
                // Keep rich mid-tone accents (like Windows blue #0078d4) with crisp white text
                // by nudging them slightly darker until white foreground meets WCAG 4.5:1.
                for step in 1..=10 {
                    let darker = mix(visible, 0, step * 4);
                    let y = luminance(darker);
                    if (1.05) / (y + 0.05) >= 4.5
                        && (surface.max(y) + 0.05) / (surface.min(y) + 0.05) >= 4.5
                    {
                        visible = darker;
                        break;
                    }
                }
            }
            p.accent = visible;
            p.accent_fg = if luminance(visible) > 0.179 {
                0
            } else {
                0xffffff
            };
            p.accent_hover = mix(visible, if p.accent_fg == 0 { 0xffffff } else { 0 }, 10);
            p.accent_soft = mix(p.surface, visible, 14);
            p.accent_border = mix(p.surface, visible, 42);
            p.selected = mix(p.surface, visible, 18);
            p.selected_hover = mix(p.surface, visible, 26);
        }
        p
    }

    pub const fn for_mode(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            canvas: 0x0d1117,
            sidebar: 0x121720,
            surface: 0x161c26,
            surface_alt: 0x1b2230,
            hover: 0x1c2432,
            selected: 0x1a2d47,
            selected_hover: 0x203756,
            segment_bg: 0x161c26,
            overlay_scrim: 0x04070cc4,
            border: 0x252f3f,
            border_subtle: 0x1b222e,
            border_strong: 0x354357,
            text: 0xf0f4fa,
            text_secondary: 0x9aa8bd,
            text_muted: 0x95a3b8,
            accent: 0x72a9ff,
            accent_hover: 0x8dbaff,
            accent_soft: 0x152842,
            accent_border: 0x274c7d,
            accent_fg: 0x09172a,
            green: 0x34d399,
            green_soft: 0x0f2b22,
            green_border: 0x1e5643,
            red: 0xf87171,
            red_soft: 0x33181d,
            red_border: 0x622b35,
            amber: 0xfbbf24,
            amber_soft: 0x2d2312,
            amber_border: 0x59421d,
            switch_off: 0x2a3546,
            switch_knob: 0xf8fafc,
        }
    }

    pub const fn light() -> Self {
        Self {
            dark: false,
            canvas: 0xf8fafc,
            sidebar: 0xf1f5f9,
            surface: 0xffffff,
            surface_alt: 0xf1f5f9,
            hover: 0xeef2f7,
            selected: 0xe0ecff,
            selected_hover: 0xd3e4ff,
            segment_bg: 0xe8edf4,
            overlay_scrim: 0x0f172a66,
            border: 0xdbe2ec,
            border_subtle: 0xe8edf4,
            border_strong: 0xcbd5e1,
            text: 0x0f172a,
            text_secondary: 0x475569,
            text_muted: 0x526279,
            accent: 0x2563eb,
            accent_hover: 0x1d4ed8,
            accent_soft: 0xeff6ff,
            accent_border: 0xbfdbfe,
            accent_fg: 0xffffff,
            green: 0x047450,
            green_soft: 0xecfdf5,
            green_border: 0xa7f3d0,
            red: 0xc32222,
            red_soft: 0xfef2f2,
            red_border: 0xfecaca,
            amber: 0xb45309,
            amber_soft: 0xfffbeb,
            amber_border: 0xfde68a,
            switch_off: 0xcbd5e1,
            switch_knob: 0xffffff,
        }
    }
}

/// Synchronizes `gpui_component::Theme` (inputs, popovers, context menus) with our `Palette`.
pub(crate) fn apply_theme(p: Palette, cx: &mut App) {
    let dark = p.dark;
    Theme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );

    Theme::update(cx, |theme| {
        let c = &mut theme.colors;
        c.background = rgb(p.canvas).into();
        c.foreground = rgb(p.text).into();
        c.primary = rgb(p.accent).into();
        c.primary_foreground = rgb(p.accent_fg).into();
        c.primary_hover = rgb(p.accent_hover).into();
        c.primary_active = rgb(p.accent).into();
        c.button_primary = rgb(p.accent).into();
        c.button_primary_foreground = rgb(p.accent_fg).into();
        c.button_primary_hover = rgb(p.accent_hover).into();
        c.button_primary_active = rgb(p.accent).into();
        c.popover = rgb(p.surface).into();
        c.popover_foreground = rgb(p.text).into();
        c.list_hover = rgb(p.hover).into();
        c.list_active = rgb(p.selected).into();
        c.accent = rgb(p.accent_soft).into();
        c.accent_foreground = rgb(p.text).into();
        c.ring = rgb(p.accent).into();
        c.border = rgb(p.border).into();
        c.input = rgb(p.border_strong).into();
        c.muted_foreground = rgb(p.text_muted).into();
    });
}

pub(crate) fn icon(name: I, color: u32) -> impl IntoElement {
    Icon::new(name).small().text_color(rgb(color))
}

pub(crate) fn dot(color: u32) -> gpui::Div {
    div()
        .size(px(6.))
        .rounded_full()
        .flex_shrink_0()
        .bg(rgb(color))
}

pub(crate) fn status_badge(
    label: impl Into<SharedString>,
    fg: u32,
    bg: u32,
    border: u32,
) -> gpui::Div {
    div()
        .flex()
        .items_center()
        .gap_1p5()
        .rounded_full()
        .px_2p5()
        .h(px(22.))
        .border_1()
        .border_color(rgb(border))
        .bg(rgb(bg))
        .text_size(px(11.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(fg))
        .child(dot(fg))
        .child(div().truncate().child(label.into()))
}

pub(crate) fn count_pill(text: impl Into<SharedString>, fg: u32, bg: u32) -> gpui::Div {
    div()
        .px_1p5()
        .h(px(18.))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .font_family("Consolas")
        .text_size(px(11.))
        .bg(rgb(bg))
        .text_color(rgb(fg))
        .child(text.into())
}

/// Tactile primary action button (filled accent, smooth hover, no harsh border).
pub(crate) fn btn_primary(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ic: Option<I>,
    p: Palette,
) -> Stateful<gpui::Div> {
    let mut el = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .h(px(32.))
        .px_3()
        .rounded_lg()
        .cursor_pointer()
        .bg(rgb(p.accent))
        .hover(move |s| s.bg(rgb(p.accent_hover)))
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(p.accent_fg));
    if let Some(i) = ic {
        el = el.child(icon(i, p.accent_fg));
    }
    el.child(label.into())
}

/// Soft surface button (subtle elevated pill, clean hover).
pub(crate) fn btn_soft(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ic: Option<I>,
    p: Palette,
) -> Stateful<gpui::Div> {
    let mut el = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .h(px(30.))
        .px_3()
        .rounded_lg()
        .cursor_pointer()
        .bg(rgb(p.surface))
        .border_1()
        .border_color(rgb(p.border))
        .hover(move |s| s.bg(rgb(p.hover)).border_color(rgb(p.border_strong)))
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(p.text));
    if let Some(i) = ic {
        el = el.child(icon(i, p.text_secondary));
    }
    el.child(label.into())
}

/// Ghost quiet button (transparent until hovered).
pub(crate) fn btn_ghost(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ic: Option<I>,
    p: Palette,
) -> Stateful<gpui::Div> {
    let mut el = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .h(px(30.))
        .px_2p5()
        .rounded_lg()
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(p.hover)).text_color(rgb(p.text)))
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(p.text_secondary));
    if let Some(i) = ic {
        el = el.child(icon(i, p.text_secondary));
    }
    el.child(label.into())
}

/// Soft semantic danger button (for Disable Firewall / Delete).
pub(crate) fn btn_danger(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    ic: Option<I>,
    p: Palette,
) -> Stateful<gpui::Div> {
    let mut el = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .h(px(32.))
        .px_3()
        .rounded_lg()
        .cursor_pointer()
        .bg(rgb(p.red_soft))
        .border_1()
        .border_color(rgb(p.red_border))
        .hover(move |s| s.bg(rgb(p.red)).text_color(rgb(0xffffff)))
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(p.red));
    if let Some(i) = ic {
        // Inherit button text color so the icon turns white together with the label on red hover.
        el = el.child(Icon::new(i).small());
    }
    el.child(label.into())
}

/// Modern pill toggle switch (replaces tiny legacy checkboxes).
pub(crate) fn toggle_switch(
    id: impl Into<gpui::ElementId>,
    on: bool,
    p: Palette,
) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .w(px(32.))
        .h(px(18.))
        .rounded_full()
        .p(px(2.))
        .flex()
        .items_center()
        .flex_shrink_0()
        .cursor_pointer()
        .bg(rgb(if on { p.green } else { p.switch_off }))
        .when(on, |d| d.justify_end())
        .when(!on, |d| d.justify_start())
        .child(div().size(px(14.)).rounded_full().bg(rgb(p.switch_knob)))
}

/// Segmented control item inside a `p.segment_bg` pill container.
pub(crate) fn seg_item(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    p: Palette,
) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .h(px(26.))
        .px_2p5()
        .rounded_md()
        .cursor_pointer()
        .text_size(px(12.))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .bg(rgb(if active { p.surface } else { p.segment_bg }))
        .border_1()
        .border_color(rgb(if active { p.border } else { p.segment_bg }))
        .text_color(rgb(if active { p.text } else { p.text_secondary }))
        .hover(move |s| if active { s } else { s.text_color(rgb(p.text)) })
        .child(label.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rivet_core::AppSettings;
    use rivet_windows::desktop::Personalization;
    #[test]
    fn system_choices_are_independent() {
        let windows = Personalization {
            dark: Some(false),
            accent: Some(0xff7700),
        };
        let mut s = AppSettings::default();
        let initial = Palette::resolve(&s, windows);
        assert!(initial.dark);
        s.system_theme = true;
        let light = Palette::resolve(&s, windows);
        assert!(!light.dark);
        assert_eq!(light.accent, Palette::light().accent);
        s.system_theme = false;
        s.system_accent = true;
        let custom = Palette::resolve(&s, windows);
        assert!(custom.dark);
        assert_ne!(custom.accent, initial.accent);
        assert_eq!(
            Palette::resolve(&s, Default::default()).accent,
            initial.accent
        );
    }
    #[test]
    fn default_text_is_readable_on_status_surfaces() {
        for p in [Palette::light(), Palette::dark()] {
            for (fg, bg) in [
                (p.text_muted, p.surface_alt),
                (p.text_muted, p.sidebar),
                (p.green, p.green_soft),
                (p.red, p.red_soft),
                (p.accent_fg, p.accent),
                (p.accent, p.surface),
            ] {
                let (a, b) = (luminance(fg), luminance(bg));
                assert!(
                    (a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5,
                    "{fg:x} on {bg:x}"
                );
            }
        }
    }

    #[test]
    fn extreme_accents_stay_readable() {
        for dark in [true, false] {
            for color in [0, 0xffffff, 0x888888, 0x55ff11, 0x0078d4] {
                let s = AppSettings {
                    dark_theme: dark,
                    accent_rgb: Some(color),
                    ..Default::default()
                };
                let p = Palette::resolve(&s, Default::default());
                for bg in [p.surface, p.accent_fg] {
                    let a = luminance(bg);
                    let b = luminance(p.accent);
                    assert!((a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5)
                }
            }
        }
    }
}
