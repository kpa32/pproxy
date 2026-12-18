//! Process icon extraction and the runtime-drawn brand icon used for the
//! window / tray.
//!
//! Icons are extracted once per unique executable path via the shell
//! (`SHGetFileInfoW`), converted from `HICON` to RGBA, and encoded to PNG so
//! GPUI can render them with `img(..)`. Results are cached by the caller.

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::Graphics::Gdi::{
    BITMAP, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, GetDC, GetDIBits, GetObjectW, HBITMAP, HDC, ReleaseDC,
};
use windows_sys::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, GetIconInfo, HICON, ICONINFO,
};

/// Extracts the large shell icon of `path` and encodes it as PNG bytes.
pub fn extract_icon_png(path: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut info = SHFILEINFOW::default();
    let rc = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut info,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if rc == 0 || info.hIcon.is_null() {
        return None;
    }
    let result =
        unsafe { hicon_to_rgba(info.hIcon) }.and_then(|(w, h, rgba)| encode_png(w, h, &rgba));
    unsafe { DestroyIcon(info.hIcon) };
    result
}

unsafe fn hicon_to_rgba(hicon: HICON) -> Option<(u32, u32, Vec<u8>)> {
    let mut info = ICONINFO::default();
    if unsafe { GetIconInfo(hicon, &mut info) } == 0 {
        return None;
    }
    let result = unsafe { read_icon_bitmaps(&info) };
    unsafe {
        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }
    }
    result
}

unsafe fn bitmap_size(hbm: HBITMAP) -> Option<(u32, u32)> {
    if hbm.is_null() {
        return None;
    }
    let mut bmp = BITMAP::default();
    let ok = unsafe {
        GetObjectW(
            hbm,
            size_of::<BITMAP>() as i32,
            &mut bmp as *mut BITMAP as *mut c_void,
        )
    };
    if ok == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
        return None;
    }
    Some((bmp.bmWidth as u32, bmp.bmHeight as u32))
}

fn dib_info(width: u32, height: u32) -> BITMAPINFO {
    BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32), // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: 0, // BI_RGB
            ..Default::default()
        },
        ..Default::default()
    }
}

unsafe fn read_dib(hdc: HDC, hbm: HBITMAP, w: u32, h: u32) -> Option<Vec<u8>> {
    let mut bmi = dib_info(w, h);
    let mut buf = vec![0u8; (w * h * 4) as usize];
    let got = unsafe {
        GetDIBits(
            hdc,
            hbm,
            0,
            h,
            buf.as_mut_ptr() as *mut c_void,
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    (got > 0).then_some(buf)
}

unsafe fn read_icon_bitmaps(info: &ICONINFO) -> Option<(u32, u32, Vec<u8>)> {
    let (w, h) = if !info.hbmColor.is_null() {
        unsafe { bitmap_size(info.hbmColor) }?
    } else {
        let (w, h) = unsafe { bitmap_size(info.hbmMask) }?;
        (w, (h / 2).max(1))
    };
    if w == 0 || h == 0 || w > 256 || h > 256 {
        return None;
    }
    let hdc = unsafe { GetDC(std::ptr::null_mut()) };
    if hdc.is_null() {
        return None;
    }
    let result = unsafe { read_icon_pixels(info, hdc, w, h) };
    unsafe { ReleaseDC(std::ptr::null_mut(), hdc) };
    result
}

unsafe fn read_icon_pixels(
    info: &ICONINFO,
    hdc: HDC,
    w: u32,
    h: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let mut pixels = if !info.hbmColor.is_null() {
        unsafe { read_dib(hdc, info.hbmColor, w, h) }
            .unwrap_or_else(|| vec![0u8; (w * h * 4) as usize])
    } else {
        vec![0u8; (w * h * 4) as usize]
    };

    let has_alpha = {
        let (px, _) = pixels.as_chunks::<4>();
        px.iter().any(|p| p[3] != 0)
    };
    if !has_alpha {
        let mask = if info.hbmMask.is_null() {
            None
        } else {
            unsafe { read_dib(hdc, info.hbmMask, w, h) }
        };
        let (px, _) = pixels.as_chunks_mut::<4>();
        match mask {
            Some(mask) => {
                // Legacy icon without an alpha channel: derive opacity from
                // the monochrome AND mask (white = transparent, black = opaque).
                let (mask_px, _) = mask.as_chunks::<4>();
                for (p, m) in px.iter_mut().zip(mask_px.iter()) {
                    let transparent = m[0] != 0 || m[1] != 0 || m[2] != 0;
                    p[3] = if transparent { 0 } else { 255 };
                }
            }
            None => {
                for p in px.iter_mut() {
                    p[3] = 255;
                }
            }
        }
    }

    // BGRA -> RGBA
    let (src, _) = pixels.as_chunks::<4>();
    let mut rgba = Vec::with_capacity(pixels.len());
    for p in src {
        rgba.extend_from_slice(&[p[2], p[1], p[0], p[3]]);
    }
    Some((w, h, rgba))
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

/// Draws the PProxy brand icon (rounded emerald tile with a white route
/// glyph) as an `HICON` for the window and system tray.
pub fn create_brand_icon() -> Option<HICON> {
    const SIZE: i32 = 32;
    let (w, h, rgba) = render_brand_rgba(SIZE as u32);
    unsafe { rgba_to_hicon(w, h, &rgba) }
}

/// Renders the brand icon at `size` and encodes it as PNG.
#[allow(dead_code)] // used by the icon generator example and tests
pub fn brand_png(size: u32) -> Option<Vec<u8>> {
    let (w, h, rgba) = render_brand_rgba(size);
    encode_png(w, h, &rgba)
}

/// Encodes the brand icon as a multi-resolution `.ico` file (PNG entries),
/// used for the executable resource and Windows installers.
#[allow(dead_code)] // used by the icon generator example and tests
pub fn brand_ico_bytes(sizes: &[u32]) -> Option<Vec<u8>> {
    if sizes.is_empty() || sizes.len() > u16::MAX as usize {
        return None;
    }
    let mut images = Vec::with_capacity(sizes.len());
    for &size in sizes {
        if !(1..=256).contains(&size) {
            return None;
        }
        images.push((size, brand_png(size)?));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len();
    for (size, png) in &images {
        let dim = if *size >= 256 { 0 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0); // palette size
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += png.len();
    }
    for (_, png) in images {
        out.extend_from_slice(&png);
    }
    Some(out)
}

/// Renders the 32px brand icon at 4x supersampling and downsamples to RGBA.
fn render_brand_rgba(size: u32) -> (u32, u32, Vec<u8>) {
    const SS: u32 = 4;
    let big = size * SS;
    let mut accum = vec![0u64; (size * size) as usize];
    let radius = 7.0f32 * SS as f32;
    let half = big as f32 / 2.0;
    let inset = 2.0f32 * SS as f32; // outer margin
    let half_box = half - inset;

    // Glyph geometry in supersampled pixels (scaled from a 32px design).
    let s = SS as f32;
    let circle_a = (10.5 * s, 22.0 * s, 3.3 * s);
    let circle_b = (21.5 * s, 10.0 * s, 3.3 * s);
    let stroke = 1.4 * s; // half thickness for lines / rings
    let segs = [
        ((10.0 * s, 22.0 * s), (16.0 * s, 22.0 * s)),
        ((16.0 * s, 22.0 * s), (16.0 * s, 10.0 * s)),
        ((16.0 * s, 10.0 * s), (21.5 * s, 10.0 * s)),
    ];

    for y in 0..big {
        for x in 0..big {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            // Rounded square SDF
            let qx = (px - half).abs() - (half_box - radius);
            let qy = (py - half).abs() - (half_box - radius);
            let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
            let dist_box = outside + qx.max(qy).min(0.0) - radius;
            let bg_cov = (0.5 - dist_box).clamp(0.0, 1.0);
            if bg_cov <= 0.0 {
                continue;
            }
            let mut glyph = 0.0f32;
            for (cx, cy, r) in [circle_a, circle_b] {
                let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
                let cov = ((r + 0.5) - d).clamp(0.0, 1.0);
                glyph = glyph.max(cov);
            }
            for ((x1, y1), (x2, y2)) in segs {
                let d = point_segment_dist(px, py, x1, y1, x2, y2);
                let cov = (stroke + 0.5 - d).clamp(0.0, 1.0);
                glyph = glyph.max(cov);
            }
            let alpha = bg_cov;
            // Emerald security tile (#059669) with a white route glyph.
            let r = (5.0 + (255.0 - 5.0) * glyph).round().clamp(0.0, 255.0) as u64;
            let g = (150.0 + (255.0 - 150.0) * glyph).round().clamp(0.0, 255.0) as u64;
            let b = (105.0 + (255.0 - 105.0) * glyph).round().clamp(0.0, 255.0) as u64;
            let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u64;
            // Each channel gets 16 bits so up to SS*SS samples fit without carry.
            let packed = (r << 48) | (g << 32) | (b << 16) | a;
            accum[(y / SS * size + x / SS) as usize] += packed;
        }
    }
    let samples = (SS * SS) as u64;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for p in accum {
        let r = ((p >> 48) & 0xffff) / samples;
        let g = ((p >> 32) & 0xffff) / samples;
        let b = ((p >> 16) & 0xffff) / samples;
        let a = (p & 0xffff) / samples;
        rgba.extend_from_slice(&[r as u8, g as u8, b as u8, a as u8]);
    }
    (size, size, rgba)
}

fn point_segment_dist(px: f32, py: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> f32 {
    let dx = x2 - x1;
    let dy = y2 - y1;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq <= f32::EPSILON {
        0.0
    } else {
        (((px - x1) * dx + (py - y1) * dy) / len_sq).clamp(0.0, 1.0)
    };
    let cx = x1 + t * dx;
    let cy = y1 + t * dy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

unsafe fn rgba_to_hicon(width: u32, height: u32, rgba: &[u8]) -> Option<HICON> {
    let bmi = dib_info(width, height);
    let mut bits: *mut c_void = std::ptr::null_mut();
    let color = unsafe {
        CreateDIBSection(
            std::ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        )
    };
    if color.is_null() || bits.is_null() {
        return None;
    }
    // RGBA -> premultiplied BGRA for the icon DIB.
    let pixel_count = (width * height) as usize;
    let dst = unsafe { std::slice::from_raw_parts_mut(bits as *mut u8, pixel_count * 4) };
    let (src, _) = rgba.as_chunks::<4>();
    let (dst, _) = dst.as_chunks_mut::<4>();
    for (src, dst) in src.iter().zip(dst.iter_mut()) {
        let a = src[3] as u32;
        dst[0] = ((src[2] as u32 * a) / 255) as u8;
        dst[1] = ((src[1] as u32 * a) / 255) as u8;
        dst[2] = ((src[0] as u32 * a) / 255) as u8;
        dst[3] = src[3];
    }
    let mask = unsafe { CreateBitmap(width as i32, height as i32, 1, 1, std::ptr::null()) };
    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask,
        hbmColor: color,
    };
    let icon = unsafe { CreateIconIndirect(&info) };
    unsafe {
        DeleteObject(color);
        if !mask.is_null() {
            DeleteObject(mask);
        }
    }
    if icon.is_null() { None } else { Some(icon) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_icon_is_created() {
        let icon = create_brand_icon().expect("brand icon");
        assert!(!icon.is_null());
        unsafe { DestroyIcon(icon) };
    }

    #[test]
    fn brand_ico_contains_requested_sizes_and_png_payloads() {
        let sizes = [16u32, 32, 48, 256];
        let ico = brand_ico_bytes(&sizes).expect("brand ico");
        assert_eq!(&ico[..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([ico[4], ico[5]]), sizes.len() as u16);
        for (i, size) in sizes.iter().enumerate() {
            let entry = &ico[6 + i * 16..6 + (i + 1) * 16];
            let expected = if *size >= 256 { 0 } else { *size as u8 };
            assert_eq!(entry[0], expected);
            assert_eq!(entry[1], expected);
            let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
            assert_eq!(&ico[offset..offset + 8], b"\x89PNG\r\n\x1a\n");
            assert!(offset + len <= ico.len());
        }
        assert!(brand_ico_bytes(&[]).is_none());
        assert!(brand_ico_bytes(&[512]).is_none());
    }

    #[test]
    fn extracts_icon_from_current_executable() {
        let exe = std::env::current_exe().unwrap();
        let png = extract_icon_png(&exe.to_string_lossy()).expect("shell icon for current exe");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let decoder = png::Decoder::new(std::io::Cursor::new(&png));
        let reader = decoder.read_info().unwrap();
        let info = reader.info();
        assert!(info.width >= 16 && info.height >= 16);
    }

    #[test]
    fn missing_path_returns_none() {
        assert!(extract_icon_png(r"C:\definitely\not\a\real\path\app.exe").is_none());
    }
}
