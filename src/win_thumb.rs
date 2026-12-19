//! Native Windows Shell thumbnail extraction via `IShellItemImageFactory`.
//! Extracts fast, hardware-accelerated thumbnails for videos (MP4, MOV, MKV, AVI, WebM),
//! images (HEIC, AVIF, RAW, JPG, PNG, WebP), and PDFs with zero external dependencies.

use std::ffi::{OsStr, c_void};
use std::io::Cursor;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::SIZE;
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, HBITMAP, ReleaseDC,
};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::Shell::SHCreateItemFromParsingName;
use windows_sys::core::{GUID, HRESULT};

const IID_ISHELL_ITEM_IMAGE_FACTORY: GUID = GUID {
    data1: 0xBCC18B79,
    data2: 0xBA16,
    data3: 0x442F,
    data4: [0x80, 0xC4, 0x8A, 0x59, 0xC3, 0x0C, 0x46, 0x3B],
};

// SIIGBF_RESIZETOFIT (0x00) | SIIGBF_THUMBNAILONLY (0x08)
const SIIGBF_THUMBNAILONLY: i32 = 0x08;
// SIIGBF_BIGGERSIZEOK (0x01) | SIIGBF_THUMBNAILONLY (0x08)
const SIIGBF_THUMBNAILONLY_BIGGER_OK: i32 = 0x09;

#[repr(C)]
struct IShellItemImageFactoryVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_image: unsafe extern "system" fn(*mut c_void, SIZE, i32, *mut HBITMAP) -> HRESULT,
}

#[repr(C)]
struct IShellItemImageFactory {
    vtbl: *const IShellItemImageFactoryVtbl,
}

/// Convert a canonicalized `\\?\C:\...` path into a normal Win32 path that Shell APIs accept.
fn strip_verbatim_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    }
}

/// Extract a real media thumbnail (never generic file icons) using Windows Shell & encode to JPEG.
pub fn extract_shell_thumbnail_jpeg(path: &Path, max_dim: u32) -> Option<Vec<u8>> {
    let clean_path = strip_verbatim_prefix(path);
    let wide: Vec<u16> = OsStr::new(&clean_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let hr_init = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        // S_OK (0) or S_FALSE (1) means we must balance with CoUninitialize
        let should_uninit = hr_init == 0 || hr_init == 1;

        let result = (|| -> Option<Vec<u8>> {
            let mut factory_ptr: *mut c_void = std::ptr::null_mut();
            let hr = SHCreateItemFromParsingName(
                wide.as_ptr(),
                std::ptr::null_mut(),
                &IID_ISHELL_ITEM_IMAGE_FACTORY,
                &mut factory_ptr,
            );
            if hr < 0 || factory_ptr.is_null() {
                return None;
            }

            let factory = factory_ptr as *mut IShellItemImageFactory;
            let vtbl = (*factory).vtbl;

            let dim = max_dim.clamp(120, 640) as i32;
            let size = SIZE { cx: dim, cy: dim };
            let mut hbm: HBITMAP = std::ptr::null_mut();

            // Prefer exact fit thumbnail; fall back to bigger-size-ok cached thumbnail
            let mut hr_img = ((*vtbl).get_image)(factory_ptr, size, SIIGBF_THUMBNAILONLY, &mut hbm);
            if hr_img < 0 || hbm.is_null() {
                hr_img = ((*vtbl).get_image)(
                    factory_ptr,
                    size,
                    SIIGBF_THUMBNAILONLY_BIGGER_OK,
                    &mut hbm,
                );
            }

            ((*vtbl).release)(factory_ptr);

            if hr_img < 0 || hbm.is_null() {
                return None;
            }

            let jpeg = hbitmap_to_jpeg(hbm, max_dim);
            DeleteObject(hbm as *mut c_void);
            jpeg
        })();

        if should_uninit {
            CoUninitialize();
        }
        result
    }
}

unsafe fn hbitmap_to_jpeg(hbm: HBITMAP, max_dim: u32) -> Option<Vec<u8>> {
    let mut bm: BITMAP = std::mem::zeroed();
    let got = GetObjectW(
        hbm as *mut c_void,
        std::mem::size_of::<BITMAP>() as i32,
        &mut bm as *mut BITMAP as *mut c_void,
    );
    if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 {
        return None;
    }

    let w = bm.bmWidth as u32;
    let h = bm.bmHeight as u32;
    if w > 4096 || h > 4096 {
        return None;
    }

    let mut bmi: BITMAPINFO = std::mem::zeroed();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: w as i32,
        biHeight: -(h as i32), // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        biSizeImage: 0,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let mut bgra = vec![0u8; (w as usize) * (h as usize) * 4];
    let hdc = GetDC(std::ptr::null_mut());
    if hdc.is_null() {
        return None;
    }

    let lines = GetDIBits(
        hdc,
        hbm,
        0,
        h,
        bgra.as_mut_ptr() as *mut c_void,
        &mut bmi,
        DIB_RGB_COLORS,
    );
    ReleaseDC(std::ptr::null_mut(), hdc);

    if lines == 0 {
        return None;
    }

    // Convert BGRA -> RGB (preserving crisp colors)
    let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
    for px in bgra.chunks_exact(4) {
        rgb.push(px[2]); // R
        rgb.push(px[1]); // G
        rgb.push(px[0]); // B
    }

    let img_buf = image::RgbImage::from_raw(w, h, rgb)?;
    let final_rgb = if w > max_dim || h > max_dim {
        image::DynamicImage::ImageRgb8(img_buf)
            .thumbnail(max_dim, max_dim)
            .to_rgb8()
    } else {
        img_buf
    };

    let mut out = Cursor::new(Vec::with_capacity(24 * 1024));
    let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80);
    enc.encode_image(&final_rgb).ok()?;
    Some(out.into_inner())
}
