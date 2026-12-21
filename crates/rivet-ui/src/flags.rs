//! Crisp miniature country flag renderer for Windows (where Segoe UI Emoji lacks colored flag glyphs).
use gpui::{IntoElement, RenderImage, div, img, prelude::*, px, rgb};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

const W: u32 = 36;
const H: u32 = 24;

struct Canvas {
    rgba: image::RgbaImage,
}

impl Canvas {
    fn new(color: u32) -> Self {
        let mut rgba = image::RgbaImage::new(W, H);
        let px = bgra(color);
        for p in rgba.pixels_mut() {
            *p = px;
        }
        Self { rgba }
    }

    fn rect(&mut self, x0: u32, y0: u32, w: u32, h: u32, color: u32) {
        let px = bgra(color);
        let x1 = (x0 + w).min(W);
        let y1 = (y0 + h).min(H);
        for y in y0.min(H)..y1 {
            for x in x0.min(W)..x1 {
                self.rgba.put_pixel(x, y, px);
            }
        }
    }

    fn circle(&mut self, cx: f32, cy: f32, r: f32, color: u32) {
        let px = bgra(color);
        let r2 = r * r;
        for y in 0..H {
            for x in 0..W {
                let dx = x as f32 + 0.5 - cx;
                let dy = y as f32 + 0.5 - cy;
                if dx * dx + dy * dy <= r2 {
                    self.rgba.put_pixel(x, y, px);
                }
            }
        }
    }

    fn h_stripes(&mut self, colors: &[u32]) {
        let n = colors.len() as u32;
        if n == 0 {
            return;
        }
        for (i, &c) in colors.iter().enumerate() {
            let y0 = (i as u32 * H) / n;
            let y1 = ((i as u32 + 1) * H) / n;
            self.rect(0, y0, W, y1 - y0, c);
        }
    }

    fn v_stripes(&mut self, colors: &[u32]) {
        let n = colors.len() as u32;
        if n == 0 {
            return;
        }
        for (i, &c) in colors.iter().enumerate() {
            let x0 = (i as u32 * W) / n;
            let x1 = ((i as u32 + 1) * W) / n;
            self.rect(x0, 0, x1 - x0, H, c);
        }
    }

    fn nordic(&mut self, bg: u32, outer: Option<u32>, inner: u32) {
        self.rect(0, 0, W, H, bg);
        if let Some(o) = outer {
            self.rect(10, 0, 7, H, o);
            self.rect(0, 8, W, 8, o);
            self.rect(12, 0, 3, H, inner);
            self.rect(0, 10, W, 4, inner);
        } else {
            self.rect(11, 0, 5, H, inner);
            self.rect(0, 9, W, 6, inner);
        }
    }

    fn left_triangle(&mut self, tip_x: f32, color: u32) {
        let px = bgra(color);
        let mid_y = H as f32 / 2.0;
        for y in 0..H {
            let dy = ((y as f32 + 0.5) - mid_y).abs();
            let max_x = tip_x * (1.0 - dy / mid_y);
            for x in 0..W {
                if (x as f32 + 0.5) <= max_x {
                    self.rgba.put_pixel(x, y, px);
                }
            }
        }
    }

    fn into_render_image(self) -> Arc<RenderImage> {
        Arc::new(RenderImage::new(vec![image::Frame::new(self.rgba)]))
    }
}

/// GPUI DirectX `RenderImage` expects BGRA channel order.
fn bgra(rgb: u32) -> image::Rgba<u8> {
    let r = ((rgb >> 16) & 0xff) as u8;
    let g = ((rgb >> 8) & 0xff) as u8;
    let b = (rgb & 0xff) as u8;
    image::Rgba([b, g, r, 255])
}

fn build_flag(code: &str) -> Option<Arc<RenderImage>> {
    let mut c = Canvas::new(0xffffff);
    match code {
        "US" => {
            for i in 0..13u32 {
                let y0 = (i * H) / 13;
                let y1 = ((i + 1) * H) / 13;
                c.rect(
                    0,
                    y0,
                    W,
                    (y1 - y0).max(1),
                    if i % 2 == 0 { 0xb22234 } else { 0xffffff },
                );
            }
            c.rect(0, 0, 16, 13, 0x3c3b6e);
            for sy in (2..12).step_by(3) {
                for sx in (2..15).step_by(3) {
                    c.rect(sx, sy, 1, 1, 0xffffff);
                }
            }
        }
        "DE" => c.h_stripes(&[0x111111, 0xdd0000, 0xffce00]),
        "NL" => c.h_stripes(&[0xae1c28, 0xffffff, 0x21468b]),
        "RU" => c.h_stripes(&[0xffffff, 0x0039a6, 0xd52b1e]),
        "UA" => c.h_stripes(&[0x0057b7, 0xffd700]),
        "PL" => c.h_stripes(&[0xffffff, 0xdc143c]),
        "AT" => c.h_stripes(&[0xed2939, 0xffffff, 0xed2939]),
        "LU" => c.h_stripes(&[0xed2939, 0xffffff, 0x00a1de]),
        "BG" => c.h_stripes(&[0xffffff, 0x00966e, 0xd62612]),
        "EE" => c.h_stripes(&[0x0072ce, 0x111111, 0xffffff]),
        "LT" => c.h_stripes(&[0xfdb913, 0x006a44, 0xc1272d]),
        "LV" => {
            c.rect(0, 0, W, 9, 0x9e3039);
            c.rect(0, 9, W, 6, 0xffffff);
            c.rect(0, 15, W, 9, 0x9e3039);
        }
        "ES" => {
            c.rect(0, 0, W, 6, 0xaa151b);
            c.rect(0, 6, W, 12, 0xf1bf00);
            c.rect(0, 18, W, 6, 0xaa151b);
            c.rect(9, 9, 4, 6, 0xaa151b);
        }
        "FR" => c.v_stripes(&[0x002395, 0xffffff, 0xed2939]),
        "IT" => c.v_stripes(&[0x009246, 0xffffff, 0xce2b37]),
        "IE" => c.v_stripes(&[0x169b62, 0xffffff, 0xff883e]),
        "BE" => c.v_stripes(&[0x111111, 0xfdda24, 0xef3340]),
        "RO" => c.v_stripes(&[0x002b7f, 0xfcd116, 0xce1126]),
        "FI" => c.nordic(0xffffff, None, 0x003580),
        "SE" => c.nordic(0x006aa7, None, 0xfecc00),
        "DK" => c.nordic(0xc60c30, None, 0xffffff),
        "NO" => c.nordic(0xba0c2f, Some(0xffffff), 0x00205b),
        "CH" => {
            c.rect(0, 0, W, H, 0xd52b1e);
            c.rect(15, 5, 6, 14, 0xffffff);
            c.rect(11, 9, 14, 6, 0xffffff);
        }
        "GB" | "UK" => {
            c.rect(0, 0, W, H, 0x012169);
            // White and red diagonals
            for y in 0..H {
                let x_main = (y * W) / H;
                let x_anti = W.saturating_sub(1 + x_main);
                c.rect(x_main.saturating_sub(2), y, 5, 1, 0xffffff);
                c.rect(x_anti.saturating_sub(2), y, 5, 1, 0xffffff);
                c.rect(x_main.saturating_sub(1), y, 2, 1, 0xc8102e);
                c.rect(x_anti.saturating_sub(1), y, 2, 1, 0xc8102e);
            }
            // White & red cross
            c.rect(14, 0, 8, H, 0xffffff);
            c.rect(0, 8, W, 8, 0xffffff);
            c.rect(16, 0, 4, H, 0xc8102e);
            c.rect(0, 10, W, 4, 0xc8102e);
        }
        "CZ" => {
            c.h_stripes(&[0xffffff, 0xd7141a]);
            c.left_triangle(18.0, 0x11457e);
        }
        "CA" => {
            c.rect(0, 0, 9, H, 0xff0000);
            c.rect(9, 0, 18, H, 0xffffff);
            c.rect(27, 0, 9, H, 0xff0000);
            c.rect(16, 7, 4, 8, 0xff0000);
            c.rect(14, 9, 8, 4, 0xff0000);
            c.rect(17, 15, 2, 4, 0xff0000);
        }
        "JP" => {
            c.rect(0, 0, W, H, 0xffffff);
            c.circle(18.0, 12.0, 6.2, 0xbc002d);
        }
        "KR" => {
            c.rect(0, 0, W, H, 0xffffff);
            c.circle(18.0, 12.0, 5.5, 0xcd2e3a);
            c.rect(12, 12, 12, 6, 0x0047a0);
            c.circle(18.0, 12.0, 5.5, 0xcd2e3a);
            for y in 12..H {
                for x in 0..W {
                    let dx = x as f32 + 0.5 - 18.0;
                    let dy = y as f32 + 0.5 - 12.0;
                    if dx * dx + dy * dy <= 5.5 * 5.5 {
                        c.rgba.put_pixel(x, y, bgra(0x0047a0));
                    }
                }
            }
            c.rect(5, 4, 4, 2, 0x111111);
            c.rect(27, 4, 4, 2, 0x111111);
            c.rect(5, 18, 4, 2, 0x111111);
            c.rect(27, 18, 4, 2, 0x111111);
        }
        "CN" => {
            c.rect(0, 0, W, H, 0xde2910);
            c.circle(7.5, 7.0, 2.7, 0xffde00);
            c.rect(12, 3, 2, 2, 0xffde00);
            c.rect(14, 6, 2, 2, 0xffde00);
            c.rect(14, 9, 2, 2, 0xffde00);
            c.rect(12, 12, 2, 2, 0xffde00);
        }
        "HK" => {
            c.rect(0, 0, W, H, 0xde2910);
            c.circle(18.0, 12.0, 4.8, 0xffffff);
            c.circle(18.0, 12.0, 2.0, 0xde2910);
        }
        "SG" => {
            c.h_stripes(&[0xef3340, 0xffffff]);
            c.circle(8.5, 6.0, 3.6, 0xffffff);
            c.circle(10.0, 6.0, 3.0, 0xef3340);
            c.rect(12, 4, 2, 2, 0xffffff);
            c.rect(14, 6, 2, 2, 0xffffff);
            c.rect(12, 8, 2, 2, 0xffffff);
        }
        "TR" => {
            c.rect(0, 0, W, H, 0xe30a17);
            c.circle(14.5, 12.0, 5.2, 0xffffff);
            c.circle(16.2, 12.0, 4.2, 0xe30a17);
            c.circle(22.5, 12.0, 2.0, 0xffffff);
        }
        "KZ" => {
            c.rect(0, 0, W, H, 0x00afca);
            c.rect(2, 2, 2, H - 4, 0xfec50c);
            c.circle(19.0, 11.5, 4.2, 0xfec50c);
        }
        "BY" => {
            c.rect(0, 0, W, 16, 0xd22730);
            c.rect(0, 16, W, 8, 0x009739);
            c.rect(0, 0, 5, H, 0xffffff);
            for y in (1..H).step_by(3) {
                c.rect(1, y, 3, 2, 0xd22730);
            }
        }
        "AU" => {
            c.rect(0, 0, W, H, 0x00008b);
            c.rect(0, 0, 16, 12, 0x012169);
            c.rect(6, 0, 4, 12, 0xffffff);
            c.rect(0, 4, 16, 4, 0xffffff);
            c.rect(7, 0, 2, 12, 0xc8102e);
            c.rect(0, 5, 16, 2, 0xc8102e);
            c.rect(7, 17, 3, 3, 0xffffff);
            c.rect(26, 6, 2, 2, 0xffffff);
            c.rect(29, 11, 2, 2, 0xffffff);
            c.rect(25, 14, 2, 2, 0xffffff);
            c.rect(28, 18, 2, 2, 0xffffff);
        }
        "BR" => {
            c.rect(0, 0, W, H, 0x009c3b);
            for y in 3..21u32 {
                let dy = (y as f32 + 0.5 - 12.0).abs();
                let half_w = 13.0 * (1.0 - dy / 9.0);
                if half_w > 0.0 {
                    let x0 = (18.0 - half_w).max(0.0) as u32;
                    let x1 = (18.0 + half_w).min(W as f32) as u32;
                    c.rect(x0, y, x1.saturating_sub(x0), 1, 0xffdf00);
                }
            }
            c.circle(18.0, 12.0, 4.6, 0x002776);
            c.rect(14, 11, 8, 2, 0xffffff);
        }
        "IN" => {
            c.h_stripes(&[0xff9933, 0xffffff, 0x138808]);
            c.circle(18.0, 12.0, 2.8, 0x000080);
        }
        "AE" => {
            c.h_stripes(&[0x00732f, 0xffffff, 0x111111]);
            c.rect(0, 0, 9, H, 0xff0000);
        }
        "IL" => {
            c.rect(0, 0, W, H, 0xffffff);
            c.rect(0, 3, W, 3, 0x0038b8);
            c.rect(0, 18, W, 3, 0x0038b8);
            c.circle(18.0, 12.0, 3.2, 0x0038b8);
            c.circle(18.0, 12.0, 1.8, 0xffffff);
        }
        _ => return None,
    }
    Some(c.into_render_image())
}

fn flag_image(code: &str) -> Option<Arc<RenderImage>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Arc<RenderImage>>>>> = OnceLock::new();
    let key = code.trim().to_ascii_uppercase();
    if key.len() != 2 {
        return None;
    }
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(cached) = guard.get(&key) {
        return cached.clone();
    }
    let img = build_flag(&key);
    guard.insert(key, img.clone());
    img
}

/// Renders a crisp 18x12 colored country flag (or a neat 2-letter pill fallback for uncommon codes).
pub(super) fn flag_element(code: &str, p: crate::theme::Palette) -> Option<gpui::AnyElement> {
    let trimmed = code.trim().to_ascii_uppercase();
    if trimmed.len() != 2 {
        return None;
    }
    if let Some(image) = flag_image(&trimmed) {
        return Some(
            div()
                .w(px(18.))
                .h(px(12.))
                .rounded(px(2.))
                .overflow_hidden()
                .border_1()
                .border_color(rgb(p.border))
                .flex_shrink_0()
                .child(img(image).w(px(18.)).h(px(12.)))
                .into_any_element(),
        );
    }
    Some(
        div()
            .px_1()
            .h(px(14.))
            .rounded(px(3.))
            .bg(rgb(p.surface_alt))
            .border_1()
            .border_color(rgb(p.border))
            .flex()
            .items_center()
            .flex_shrink_0()
            .font_family("Consolas")
            .text_size(px(9.5))
            .text_color(rgb(p.text_secondary))
            .child(trimmed)
            .into_any_element(),
    )
}
