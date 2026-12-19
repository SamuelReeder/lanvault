use crate::fs_vault::{MediaKind, classify_extension, guess_media_mime};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use image::DynamicImage;
use lru::LruCache;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Cursor, SeekFrom};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;

/// Bounded RAM-only LRU byte cache (zero disk writes, privacy-preserving).
pub struct RamByteCache {
    inner: Mutex<RamCacheInner>,
}

struct RamCacheInner {
    map: LruCache<String, Bytes>,
    current_bytes: usize,
    max_bytes: usize,
}

impl RamByteCache {
    pub fn new(max_mb: usize) -> Self {
        let max_bytes = max_mb.max(16) * 1024 * 1024;
        Self {
            inner: Mutex::new(RamCacheInner {
                map: LruCache::new(NonZeroUsize::new(8192).unwrap()),
                current_bytes: 0,
                max_bytes,
            }),
        }
    }

    pub fn get(&self, key: &str) -> Option<Bytes> {
        self.inner.lock().ok()?.map.get(key).cloned()
    }

    pub fn put(&self, key: String, val: Bytes) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let sz = val.len();
        if sz > guard.max_bytes / 4 {
            return;
        }
        if let Some(old) = guard.map.put(key, val) {
            guard.current_bytes = guard.current_bytes.saturating_sub(old.len());
        }
        guard.current_bytes = guard.current_bytes.saturating_add(sz);
        while guard.current_bytes > guard.max_bytes {
            if let Some((_, evicted)) = guard.map.pop_lru() {
                guard.current_bytes = guard.current_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VideoProbeInfo {
    pub duration_secs: f64,
    pub width: u32,
    pub height: u32,
    pub sprite_cols: u32,
    pub sprite_rows: u32,
    pub tile_w: u32,
    pub tile_h: u32,
}

pub struct MediaEngine {
    thumb_cache: RamByteCache,
    probe_cache: Mutex<LruCache<String, VideoProbeInfo>>,
    decode_sem: Arc<Semaphore>,
    ffmpeg_path: Option<PathBuf>,
    ffprobe_path: Option<PathBuf>,
}

impl MediaEngine {
    pub fn new(cache_mb: usize) -> Self {
        let ffmpeg_path = find_executable("ffmpeg");
        let ffprobe_path = find_executable("ffprobe");
        let concurrency = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 6))
            .unwrap_or(4);

        Self {
            thumb_cache: RamByteCache::new(cache_mb),
            probe_cache: Mutex::new(LruCache::new(NonZeroUsize::new(2048).unwrap())),
            decode_sem: Arc::new(Semaphore::new(concurrency)),
            ffmpeg_path,
            ffprobe_path,
        }
    }

    pub fn has_ffmpeg(&self) -> bool {
        self.ffmpeg_path.is_some()
    }

    pub fn has_native_video_thumbs(&self) -> bool {
        self.ffmpeg_path.is_some() || cfg!(windows)
    }

    /// Generate or fetch a cached JPEG thumbnail (image or video poster).
    pub async fn get_thumbnail(
        &self,
        file_path: PathBuf,
        max_dim: u32,
    ) -> Result<Option<(Bytes, String)>, String> {
        let meta = tokio::fs::metadata(&file_path)
            .await
            .map_err(|_| "File not found".to_string())?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let size = meta.len();
        let dim = max_dim.clamp(120, 640);
        let cache_key = format!("thumb:{}:{}:{}:{}", file_path.display(), size, mtime, dim);
        let etag = make_etag(&cache_key);

        if let Some(cached) = self.thumb_cache.get(&cache_key) {
            return Ok(Some((cached, etag)));
        }

        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();
        let kind = classify_extension(&ext);

        let _permit = self
            .decode_sem
            .acquire()
            .await
            .map_err(|_| "Decoder busy".to_string())?;

        // Re-check cache after acquiring semaphore
        if let Some(cached) = self.thumb_cache.get(&cache_key) {
            return Ok(Some((cached, etag)));
        }

        let generated: Option<Vec<u8>> = match kind {
            MediaKind::Image => {
                if ext == "svg" {
                    // Do not rasterize SVG via image crate; let UI render safely inside <img>
                    return Ok(None);
                }
                let p = file_path.clone();
                let ffmpeg = self.ffmpeg_path.clone();
                tokio::task::spawn_blocking(move || generate_image_thumb(&p, dim, ffmpeg.as_deref()))
                    .await
                    .map_err(|e| format!("Thumb worker failed: {e}"))?
            }
            MediaKind::Video => {
                let p = file_path.clone();
                let ffmpeg = self.ffmpeg_path.clone();
                tokio::task::spawn_blocking(move || generate_video_thumb(ffmpeg.as_deref(), &p, dim))
                    .await
                    .map_err(|e| format!("Video thumb worker failed: {e}"))?
            }
            MediaKind::Doc => {
                #[cfg(windows)]
                {
                    let p = file_path.clone();
                    tokio::task::spawn_blocking(move || {
                        crate::win_thumb::extract_shell_thumbnail_jpeg(&p, dim)
                    })
                    .await
                    .map_err(|e| format!("Doc thumb worker failed: {e}"))?
                }
                #[cfg(not(windows))]
                {
                    None
                }
            }
            _ => None,
        };

        if let Some(bytes_vec) = generated {
            let b = Bytes::from(bytes_vec);
            self.thumb_cache.put(cache_key, b.clone());
            Ok(Some((b, etag)))
        } else {
            Ok(None)
        }
    }

    /// Probe video duration/dimensions using ffprobe (cached in RAM).
    pub async fn probe_video(&self, file_path: PathBuf) -> Option<VideoProbeInfo> {
        let ffprobe = self.ffprobe_path.clone()?;
        let meta = tokio::fs::metadata(&file_path).await.ok()?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = format!("probe:{}:{}:{}", file_path.display(), meta.len(), mtime);
        if let Ok(mut guard) = self.probe_cache.lock() {
            if let Some(info) = guard.get(&key) {
                return Some(info.clone());
            }
        }

        let p = file_path.clone();
        let info = tokio::task::spawn_blocking(move || run_ffprobe(&ffprobe, &p))
            .await
            .ok()??;

        if let Ok(mut guard) = self.probe_cache.lock() {
            guard.put(key, info.clone());
        }
        Some(info)
    }

    /// Extract a single video frame at timestamp `t_secs` for instant seek-bar scrubbing preview.
    pub async fn get_video_frame(
        &self,
        file_path: PathBuf,
        t_secs: f64,
    ) -> Result<Option<(Bytes, String)>, String> {
        let Some(ffmpeg) = self.ffmpeg_path.clone() else {
            return Ok(None);
        };
        let meta = tokio::fs::metadata(&file_path)
            .await
            .map_err(|_| "Not found".to_string())?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Quantize timestamp to 1-second buckets for ultra-high cache hit rate during scrubbing
        let bucket = t_secs.max(0.0).floor() as u64;
        let cache_key = format!(
            "frame:{}:{}:{}:{}",
            file_path.display(),
            meta.len(),
            mtime,
            bucket
        );
        let etag = make_etag(&cache_key);
        if let Some(cached) = self.thumb_cache.get(&cache_key) {
            return Ok(Some((cached, etag)));
        }

        let _permit = self
            .decode_sem
            .acquire()
            .await
            .map_err(|_| "Busy".to_string())?;

        let p = file_path.clone();
        let bytes = tokio::task::spawn_blocking(move || {
            let ss = format!("{bucket}.0");
            let out = Command::new(&ffmpeg)
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-ss",
                    &ss,
                    "-i",
                ])
                .arg(&p)
                .args([
                    "-frames:v",
                    "1",
                    "-vf",
                    "scale=240:-2:flags=fast_bilinear",
                    "-q:v",
                    "6",
                    "-f",
                    "image2pipe",
                    "-vcodec",
                    "mjpeg",
                    "pipe:1",
                ])
                .output()
                .ok()?;
            if out.status.success() && !out.stdout.is_empty() {
                Some(out.stdout)
            } else {
                None
            }
        })
        .await
        .map_err(|_| "Frame task failed".to_string())?;

        if let Some(buf) = bytes {
            let b = Bytes::from(buf);
            self.thumb_cache.put(cache_key, b.clone());
            Ok(Some((b, etag)))
        } else {
            Ok(None)
        }
    }

    /// Generate a 5x5 (25-frame) JPEG storyboard sprite sheet for 0ms seek-bar scrub preview!
    pub async fn get_video_sprite(
        &self,
        file_path: PathBuf,
    ) -> Result<Option<(Bytes, VideoProbeInfo, String)>, String> {
        let Some(ffmpeg) = self.ffmpeg_path.clone() else {
            return Ok(None);
        };
        let Some(probe) = self.probe_video(file_path.clone()).await else {
            return Ok(None);
        };
        if probe.duration_secs <= 0.5 {
            return Ok(None);
        }

        let meta = tokio::fs::metadata(&file_path)
            .await
            .map_err(|_| "Not found".to_string())?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cache_key = format!("sprite:{}:{}:{}", file_path.display(), meta.len(), mtime);
        let etag = make_etag(&cache_key);

        if let Some(cached) = self.thumb_cache.get(&cache_key) {
            return Ok(Some((cached, probe, etag)));
        }

        let _permit = self
            .decode_sem
            .acquire()
            .await
            .map_err(|_| "Busy".to_string())?;
        if let Some(cached) = self.thumb_cache.get(&cache_key) {
            return Ok(Some((cached, probe, etag)));
        }

        let p = file_path.clone();
        let total_frames = (probe.sprite_cols * probe.sprite_rows) as f64;
        let fps = (total_frames / probe.duration_secs).max(0.001);
        let vf = format!(
            "fps={fps:.6},scale={}:{}:force_original_aspect_ratio=decrease,pad={}:{}:(ow-iw)/2:(oh-ih)/2:black,tile={}x{}",
            probe.tile_w, probe.tile_h, probe.tile_w, probe.tile_h, probe.sprite_cols, probe.sprite_rows
        );

        let bytes = tokio::task::spawn_blocking(move || {
            let out = Command::new(&ffmpeg)
                .args(["-hide_banner", "-loglevel", "error", "-skip_frame", "nokey", "-i"])
                .arg(&p)
                .args([
                    "-vf",
                    &vf,
                    "-frames:v",
                    "1",
                    "-q:v",
                    "6",
                    "-f",
                    "image2pipe",
                    "-vcodec",
                    "mjpeg",
                    "pipe:1",
                ])
                .output()
                .ok()?;
            if out.status.success() && !out.stdout.is_empty() {
                Some(out.stdout)
            } else {
                None
            }
        })
        .await
        .map_err(|_| "Sprite failed".to_string())?;

        if let Some(buf) = bytes {
            let b = Bytes::from(buf);
            self.thumb_cache.put(cache_key, b.clone());
            Ok(Some((b, probe, etag)))
        } else {
            Ok(None)
        }
    }
}

/// Strictly read-only, zero-copy HTTP Range file streamer compliant with iOS/iPadOS Safari AVPlayer.
pub async fn stream_file_response(
    file_path: &Path,
    req_headers: &HeaderMap,
    is_head: bool,
    force_download: bool,
) -> Response {
    let Ok(meta) = tokio::fs::metadata(file_path).await else {
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    };
    if !meta.is_file() {
        return (StatusCode::NOT_FOUND, "Not a file").into_response();
    }

    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{:x}-{:x}\"", file_size, mtime_secs);

    // Handle 304 Not Modified
    if let Some(inm) = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm.trim() == etag {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, etag),
                    (header::CACHE_CONTROL, "private, max-age=3600".to_string()),
                ],
            )
                .into_response();
        }
    }

    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();
    let mime = guess_media_mime(&ext, file_path);

    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("media");

    // Parse HTTP Range header (strict RFC 9110 support required by Safari <video>)
    let range_header = req_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .filter(|_| {
            // Respect If-Range if provided
            req_headers
                .get(header::IF_RANGE)
                .and_then(|v| v.to_str().ok())
                .map(|ir| ir.trim() == etag)
                .unwrap_or(true)
        });

    let (status, start, end) = if let Some(rh) = range_header {
        match parse_single_range(rh, file_size) {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None => {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{file_size}"))],
                )
                    .into_response();
            }
        }
    } else {
        (
            StatusCode::OK,
            0,
            file_size.saturating_sub(1),
        )
    };

    let content_len = if file_size == 0 {
        0
    } else {
        end - start + 1
    };

    let mut resp_builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, &mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, "private, max-age=3600");

    if status == StatusCode::PARTIAL_CONTENT {
        resp_builder = resp_builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{file_size}"),
        );
    }

    // SVG XSS protection: sandbox any directly opened SVG
    if ext == "svg" && !force_download {
        resp_builder = resp_builder.header(
            header::CONTENT_SECURITY_POLICY,
            "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
        );
    }

    if force_download {
        let ascii_fallback: String = file_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let encoded = utf8_percent_encode(file_name, NON_ALPHANUMERIC).to_string();
        resp_builder = resp_builder.header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"),
        );
    }

    if is_head || content_len == 0 {
        return resp_builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let Ok(mut file) = File::open(file_path).await else {
        return (StatusCode::FORBIDDEN, "Cannot open file").into_response();
    };
    if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Seek failed").into_response();
    }

    let limited = file.take(content_len);
    let stream = ReaderStream::with_capacity(limited, 64 * 1024);
    resp_builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn parse_single_range(header_val: &str, file_size: u64) -> Option<(u64, u64)> {
    if file_size == 0 {
        return None;
    }
    let spec = header_val.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (s_str, e_str) = first.split_once('-')?;

    if s_str.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = e_str.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = file_size.saturating_sub(suffix);
        Some((start, file_size - 1))
    } else {
        let start: u64 = s_str.trim().parse().ok()?;
        if start >= file_size {
            return None;
        }
        let end = if e_str.trim().is_empty() {
            file_size - 1
        } else {
            let parsed: u64 = e_str.trim().parse().ok()?;
            parsed.min(file_size - 1)
        };
        if end < start {
            return None;
        }
        Some((start, end))
    }
}

fn generate_image_thumb(path: &Path, max_dim: u32, ffmpeg: Option<&Path>) -> Option<Vec<u8>> {
    // Fast pure-Rust decode + EXIF orientation fix
    if let Ok(img) = image::open(path) {
        let oriented = apply_exif_orientation(path, img);
        let thumb = oriented.thumbnail(max_dim, max_dim);
        let rgb = thumb.to_rgb8();
        let mut buf = Cursor::new(Vec::with_capacity(24 * 1024));
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 78);
        if encoder.encode_image(&rgb).is_ok() {
            return Some(buf.into_inner());
        }
    }

    // Native Windows Shell fallback (handles iPhone HEIC/HEIF, AVIF, RAW, etc. with zero deps!)
    #[cfg(windows)]
    if let Some(jpeg) = crate::win_thumb::extract_shell_thumbnail_jpeg(path, max_dim) {
        return Some(jpeg);
    }

    // Fallback to ffmpeg for HEIC/AVIF/exotic image formats if ffmpeg is available
    let ffmpeg = ffmpeg?;
    let vf = format!(
        "scale='min({max_dim},iw)':'min({max_dim},ih)':force_original_aspect_ratio=decrease"
    );
    let out = Command::new(ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-i"])
        .arg(path)
        .args([
            "-frames:v",
            "1",
            "-vf",
            &vf,
            "-q:v",
            "5",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "pipe:1",
        ])
        .output()
        .ok()?;
    if out.status.success() && !out.stdout.is_empty() {
        Some(out.stdout)
    } else {
        None
    }
}

fn apply_exif_orientation(path: &Path, img: DynamicImage) -> DynamicImage {
    let Ok(file) = std::fs::File::open(path) else {
        return img;
    };
    let mut reader = std::io::BufReader::new(file);
    let Ok(exif) = exif::Reader::new().read_from_container(&mut reader) else {
        return img;
    };
    let Some(field) = exif.get_field(exif::Tag::Orientation, exif::In::PRIMARY) else {
        return img;
    };
    match field.value.get_uint(0) {
        Some(2) => img.fliph(),
        Some(3) => img.rotate180(),
        Some(4) => img.flipv(),
        Some(5) => img.rotate90().fliph(),
        Some(6) => img.rotate90(),
        Some(7) => img.rotate270().fliph(),
        Some(8) => img.rotate270(),
        _ => img,
    }
}

fn generate_video_thumb(ffmpeg: Option<&Path>, path: &Path, max_dim: u32) -> Option<Vec<u8>> {
    // Fast native Windows Shell thumbnail first on Windows (instant OS cache / Media Foundation!)
    #[cfg(windows)]
    if let Some(jpeg) = crate::win_thumb::extract_shell_thumbnail_jpeg(path, max_dim) {
        return Some(jpeg);
    }

    let ffmpeg = ffmpeg?;
    let vf = format!(
        "scale='min({max_dim},iw)':'min({max_dim},ih)':force_original_aspect_ratio=decrease"
    );
    // Try seeking 2 seconds in first (avoids black intro frames), then fallback to 0s
    for ss in ["2.0", "0.0"] {
        let out = Command::new(ffmpeg)
            .args(["-hide_banner", "-loglevel", "error", "-ss", ss, "-i"])
            .arg(path)
            .args([
                "-frames:v",
                "1",
                "-vf",
                &vf,
                "-q:v",
                "5",
                "-f",
                "image2pipe",
                "-vcodec",
                "mjpeg",
                "pipe:1",
            ])
            .output()
            .ok()?;
        if out.status.success() && !out.stdout.is_empty() {
            return Some(out.stdout);
        }
    }
    None
}

fn run_ffprobe(ffprobe: &Path, path: &Path) -> Option<VideoProbeInfo> {
    let out = Command::new(ffprobe)
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height:format=duration",
            "-of",
            "json",
        ])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let duration_secs = val
        .pointer("/format/duration")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let width = val
        .pointer("/streams/0/width")
        .and_then(|v| v.as_u64())
        .unwrap_or(160) as u32;
    let height = val
        .pointer("/streams/0/height")
        .and_then(|v| v.as_u64())
        .unwrap_or(90) as u32;

    Some(VideoProbeInfo {
        duration_secs,
        width,
        height,
        sprite_cols: 5,
        sprite_rows: 5,
        tile_w: 160,
        tile_h: 90,
    })
}

fn find_executable(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let candidates = [format!("{name}.exe"), name.to_string()];
    #[cfg(not(windows))]
    let candidates = [name.to_string()];

    for dir in std::env::split_paths(&path_var) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn make_etag(key: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    let digest = h.finalize();
    format!("\"{}\"", hex::encode(&digest[..12]))
}

pub fn cached_jpeg_response(data: Bytes, etag: String, req_headers: &HeaderMap) -> Response {
    if let Some(inm) = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm.trim() == etag {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, etag),
                    (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
                ],
            )
                .into_response();
        }
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"))
        .header(header::CONTENT_LENGTH, data.len().to_string())
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, "private, max-age=86400")
        .body(Body::from(data))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
