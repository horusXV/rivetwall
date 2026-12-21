use windows::{
    Win32::{
        Graphics::Gdi::*,
        Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
        UI::{
            Shell::{
                ExtractIconExW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SMALLICON,
                SHGetFileInfoW,
            },
            WindowsAndMessaging::*,
        },
    },
    core::HSTRING,
};
struct Icon(HICON);
struct Dc(HDC);
struct Bitmap(HBITMAP);
impl Drop for Icon {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyIcon(self.0);
        }
    }
}
impl Drop for Dc {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteDC(self.0);
        }
    }
}
impl Drop for Bitmap {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(self.0.into());
        }
    }
}

/// A 16x16, top-down BGRA icon, copied before releasing all GDI objects.
pub fn extract(path: &str) -> Option<Vec<u8>> {
    extract_sized(path, 16)
}

/// A 32x32, top-down BGRA icon for notification banners and detail views.
pub fn extract_large(path: &str) -> Option<Vec<u8>> {
    extract_sized(path, 32)
}

fn extract_sized(path: &str, size: i32) -> Option<Vec<u8>> {
    if !std::path::Path::new(path).is_file() || size <= 0 {
        return None;
    }
    let byte_len = (size as usize) * (size as usize) * 4;
    let large = size > 16;
    unsafe {
        let wide = HSTRING::from(path);
        let mut handle = HICON::default();
        let extracted = if large {
            ExtractIconExW(&wide, 0, Some(&mut handle), None, 1)
        } else {
            ExtractIconExW(&wide, 0, None, Some(&mut handle), 1)
        };
        if extracted != 1 || handle.is_invalid() {
            let mut shfi = SHFILEINFOW::default();
            let ok = SHGetFileInfoW(
                &wide,
                FILE_ATTRIBUTE_NORMAL,
                Some(&mut shfi),
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON
                    | if large {
                        SHGFI_LARGEICON
                    } else {
                        SHGFI_SMALLICON
                    },
            );
            if ok == 0 || shfi.hIcon.is_invalid() {
                return None;
            }
            handle = shfi.hIcon;
        }
        let icon = Icon(handle);
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size,
                biHeight: -size,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let image = Bitmap(CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0).ok()?);
        if bits.is_null() {
            return None;
        }
        let dc = Dc(CreateCompatibleDC(None));
        if dc.0.is_invalid() {
            return None;
        }
        let old = SelectObject(dc.0, image.0.into());
        if old.is_invalid() {
            return None;
        }
        bits.cast::<u8>().write_bytes(0, byte_len);
        let result = DrawIconEx(dc.0, 0, 0, icon.0, size, size, 0, None, DI_NORMAL);
        SelectObject(dc.0, old);
        result.ok()?;
        if !GdiFlush().as_bool() {
            return None;
        }
        let pixels = std::slice::from_raw_parts(bits.cast::<u8>(), byte_len);
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[3] != 0)
            .then(|| pixels.to_vec())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_icon_falls_back() {
        assert!(super::extract(r"C:\__RivetwallMissingDir__\no-icon.exe").is_none())
    }
    #[test]
    fn extract_system_icon() {
        let root =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let shell = root.join("shell32.dll");
        let pixels = super::extract(&shell.to_string_lossy()).expect("Windows shell icon");
        assert_eq!(pixels.len(), 1024);
        let cmd = root.join("cmd.exe");
        let cmd_pixels = super::extract(&cmd.to_string_lossy()).expect("cmd.exe icon");
        assert_eq!(cmd_pixels.len(), 1024);
    }
}
