use crate::fs_vault::{MediaKind, SortBy, SortOrder, VaultFs};
use crate::media::{MediaEngine, cached_jpeg_response, stream_file_response};
use crate::security::{
    AuthManager, extract_session_cookie, require_auth_middleware, verify_same_origin,
};
use crate::tls::build_ios_mobileconfig;
use crate::web;
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<AuthManager>,
    pub vault: Arc<VaultFs>,
    pub media: Arc<MediaEngine>,
    pub tls_enabled: bool,
    pub ca_cert_der: Option<Arc<Vec<u8>>>,
    pub ca_fingerprint: Option<String>,
    pub host_os: &'static str,
}

pub fn build_router(state: AppState) -> Router {
    let auth_for_mw = state.auth.clone();

    // Protected strictly read-only media & browsing routes
    let protected_api = Router::new()
        .route("/api/sessions", get(list_sessions))
        .route("/api/auth/revoke-others", post(revoke_other_sessions))
        .route("/api/roots", get(get_roots))
        .route("/api/list", get(list_directory))
        .route("/api/peek", get(peek_folder))
        .route("/api/search", get(search_files))
        .route("/api/media/{root}/{*path}", get(stream_media).head(stream_media))
        .route(
            "/api/download/{root}/{*path}",
            get(download_media).head(download_media),
        )
        .route("/api/thumb/{root}/{*path}", get(get_thumb))
        .route("/api/probe/{root}/{*path}", get(probe_video))
        .route("/api/sprite/{root}/{*path}", get(get_sprite))
        .route("/api/frame/{root}/{*path}", get(get_frame))
        .route_layer(middleware::from_fn_with_state(
            auth_for_mw,
            require_auth_middleware,
        ));

    // Public UI shell, auth endpoints, and public CA trust helper (zero media data exposed!)
    Router::new()
        .route("/", get(web::index_html))
        .route("/pair", get(web::index_html))
        .route("/styles.css", get(web::styles_css))
        .route("/app.js", get(web::app_js))
        .route("/manifest.json", get(web::manifest_json))
        .route("/trust", get(trust_guide_html))
        .route("/cert/lanvault-ca.cer", get(download_ca_cer))
        .route("/cert/lanvault-ca.mobileconfig", get(download_ca_mobileconfig))
        .route("/api/status", get(api_status))
        .route(
            "/api/auth/login",
            post(auth_login).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/auth/pair",
            post(auth_pair).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/auth/logout",
            post(auth_logout).layer(DefaultBodyLimit::max(256)),
        )
        .merge(protected_api)
        .with_state(state)
}

async fn api_status(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let authed = extract_session_cookie(&headers)
        .and_then(|t| state.auth.validate_session(&t, addr.ip()))
        .is_some();

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "authenticated": authed,
            "tls": state.tls_enabled,
            "read_only": true,
            "has_ffmpeg": state.media.has_ffmpeg(),
            "has_video_thumbs": state.media.has_native_video_thumbs(),
            "host_os": state.host_os,
            "version": env!("CARGO_PKG_VERSION"),
            "ca_fingerprint": state.ca_fingerprint,
        })),
    )
}

#[derive(Deserialize)]
struct LoginReq {
    passcode: String,
}

async fn auth_login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginReq>,
) -> Response {
    if !verify_same_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin request blocked").into_response();
    }
    let ip = addr.ip();
    if let Err(retry_secs) = state.auth.check_rate_limit(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_secs.to_string())],
            Json(serde_json::json!({
                "error": "rate_limited",
                "message": format!("Too many failed attempts. Try again in {} seconds.", retry_secs),
                "retry_after": retry_secs,
            })),
        )
            .into_response();
    }

    if !state.auth.verify_passcode(&payload.passcode) {
        let delay_ms = state.auth.record_failure(ip);
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        return (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "error": "invalid_passcode",
                "message": "Invalid passcode"
            })),
        )
            .into_response();
    }

    state.auth.clear_failures(ip);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let token = state.auth.create_session(ip, ua);
    let cookie = state.auth.build_set_cookie(&token);

    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
struct PairReq {
    token: String,
}

async fn auth_pair(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<PairReq>,
) -> Response {
    if !verify_same_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin request blocked").into_response();
    }
    let ip = addr.ip();
    if let Err(retry_secs) = state.auth.check_rate_limit(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_secs.to_string())],
            Json(serde_json::json!({
                "error": "rate_limited",
                "message": "Too many failed attempts."
            })),
        )
            .into_response();
    }

    if !state.auth.consume_pairing_token(&payload.token) {
        let delay_ms = state.auth.record_failure(ip);
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        return (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "error": "invalid_pair_token",
                "message": "QR pairing link expired or already used. Enter passcode or generate a new QR code in the PC terminal (press 'p')."
            })),
        )
            .into_response();
    }

    state.auth.clear_failures(ip);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let token = state.auth.create_session(ip, ua);
    let cookie = state.auth.build_set_cookie(&token);

    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn auth_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_cookie(&headers) {
        state.auth.revoke_session(&token);
    }
    let clear = state.auth.build_clear_cookie();
    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn list_sessions(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let cur = extract_session_cookie(&headers);
    let sessions = state.auth.active_sessions(cur.as_deref());
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "sessions": sessions })),
    )
}

async fn revoke_other_sessions(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !verify_same_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin request blocked").into_response();
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let revoked = state.auth.revoke_all_sessions();
    let new_token = state.auth.create_session(addr.ip(), ua);
    let cookie = state.auth.build_set_cookie(&new_token);

    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "ok": true, "revoked": revoked.saturating_sub(1) })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
struct RootsQuery {
    #[serde(default)]
    refresh: bool,
}

async fn get_roots(
    State(state): State<AppState>,
    Query(q): Query<RootsQuery>,
) -> impl IntoResponse {
    let vault = state.vault.clone();
    let roots = tokio::task::spawn_blocking(move || {
        if q.refresh {
            vault.refresh_roots()
        } else {
            vault.list_roots()
        }
    })
    .await
    .unwrap_or_default();

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "roots": roots })),
    )
}

#[derive(Deserialize)]
struct ListQuery {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    sort: SortBy,
    #[serde(default)]
    order: SortOrder,
    #[serde(default = "default_true")]
    folders_first: bool,
    kind: Option<MediaKind>,
}

fn default_true() -> bool {
    true
}

async fn list_directory(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> Response {
    let vault = state.vault.clone();
    let res = tokio::task::spawn_blocking(move || {
        vault.list_dir(
            &q.root,
            &q.path,
            q.sort,
            q.order,
            q.folders_first,
            q.kind,
        )
    })
    .await;

    match res {
        Ok(Ok(listing)) => ([(header::CACHE_CONTROL, "no-store")], Json(listing)).into_response(),
        Ok(Err(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct PeekQuery {
    root: String,
    #[serde(default)]
    path: String,
}

async fn peek_folder(State(state): State<AppState>, Query(q): Query<PeekQuery>) -> Response {
    let vault = state.vault.clone();
    let res = tokio::task::spawn_blocking(move || vault.peek_folder(&q.root, &q.path)).await;
    match res {
        Ok(Ok(peek)) => ([(header::CACHE_CONTROL, "no-store")], Json(peek)).into_response(),
        Ok(Err(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    root: Option<String>,
    path: Option<String>,
    kind: Option<MediaKind>,
    min_size: Option<u64>,
    max_size: Option<u64>,
    #[serde(default)]
    sort: SortBy,
    #[serde(default)]
    order: SortOrder,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    250
}

async fn search_files(State(state): State<AppState>, Query(q): Query<SearchQuery>) -> Response {
    let vault = state.vault.clone();
    let res = tokio::task::spawn_blocking(move || {
        vault.search(
            q.root.as_deref().filter(|s| !s.is_empty()),
            q.path.as_deref(),
            &q.q,
            q.kind,
            q.min_size,
            q.max_size,
            q.sort,
            q.order,
            q.limit,
        )
    })
    .await;

    match res {
        Ok(Ok(entries)) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "total": entries.len(),
                "entries": entries
            })),
        )
            .into_response(),
        Ok(Err(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn decode_rel_path(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

async fn stream_media(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path((root, raw_path)): Path<(String, String)>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    match state.vault.resolve_path(&root, &rel, true) {
        Ok((_, full_path, _)) => {
            stream_file_response(&full_path, &headers, method == Method::HEAD, false).await
        }
        Err(_) => (StatusCode::NOT_FOUND, "Media not found").into_response(),
    }
}

async fn download_media(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path((root, raw_path)): Path<(String, String)>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    match state.vault.resolve_path(&root, &rel, true) {
        Ok((_, full_path, _)) => {
            stream_file_response(&full_path, &headers, method == Method::HEAD, true).await
        }
        Err(_) => (StatusCode::NOT_FOUND, "File not found").into_response(),
    }
}

#[derive(Deserialize)]
struct ThumbQuery {
    #[serde(default = "default_thumb_size")]
    size: u32,
}

fn default_thumb_size() -> u32 {
    360
}

async fn get_thumb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((root, raw_path)): Path<(String, String)>,
    Query(q): Query<ThumbQuery>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    let Ok((_, full_path, _)) = state.vault.resolve_path(&root, &rel, true) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    match state.media.get_thumbnail(full_path, q.size).await {
        Ok(Some((bytes, etag))) => cached_jpeg_response(bytes, etag, &headers),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn probe_video(
    State(state): State<AppState>,
    Path((root, raw_path)): Path<(String, String)>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    let Ok((_, full_path, _)) = state.vault.resolve_path(&root, &rel, true) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state.media.probe_video(full_path).await {
        Some(info) => (
            [(header::CACHE_CONTROL, "private, max-age=3600")],
            Json(info),
        )
            .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn get_sprite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((root, raw_path)): Path<(String, String)>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    let Ok((_, full_path, _)) = state.vault.resolve_path(&root, &rel, true) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state.media.get_video_sprite(full_path).await {
        Ok(Some((bytes, _probe, etag))) => cached_jpeg_response(bytes, etag, &headers),
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

#[derive(Deserialize)]
struct FrameQuery {
    #[serde(default)]
    t: f64,
}

async fn get_frame(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((root, raw_path)): Path<(String, String)>,
    Query(q): Query<FrameQuery>,
) -> Response {
    let rel = decode_rel_path(&raw_path);
    let Ok((_, full_path, _)) = state.vault.resolve_path(&root, &rel, true) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state.media.get_video_frame(full_path, q.t).await {
        Ok(Some((bytes, etag))) => cached_jpeg_response(bytes, etag, &headers),
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn download_ca_cer(State(state): State<AppState>) -> Response {
    let Some(der) = &state.ca_cert_der else {
        return (StatusCode::NOT_FOUND, "TLS is not enabled").into_response();
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/pkix-cert")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"lanvault-ca.cer\"",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(der.as_ref().clone()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn download_ca_mobileconfig(State(state): State<AppState>) -> Response {
    let Some(der) = &state.ca_cert_der else {
        return (StatusCode::NOT_FOUND, "TLS is not enabled").into_response();
    };
    let xml = build_ios_mobileconfig(der);
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "application/x-apple-aspen-config; charset=utf-8",
        )
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"LanVault-HTTPS.mobileconfig\"",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(xml))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn trust_guide_html(State(state): State<AppState>) -> impl IntoResponse {
    let fp = state
        .ca_fingerprint
        .as_deref()
        .unwrap_or("TLS not active");
    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>LanVault — iPad/iPhone HTTPS Setup</title>
<style>
  body{{margin:0;background:#0a0a0c;color:#f2f2f7;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif;padding:24px;line-height:1.5}}
  .card{{max-width:520px;margin:20px auto;background:#16161a;border:1px solid #2c2c34;border-radius:16px;padding:24px}}
  h1{{margin:0 0 8px;font-size:22px}}
  p{{color:#a1a1aa;font-size:14px}}
  ol{{padding-left:20px;color:#e4e4e7;font-size:15px}}
  li{{margin:10px 0}}
  .btn{{display:block;text-align:center;background:#0a84ff;color:#fff;text-decoration:none;font-weight:600;padding:14px 18px;border-radius:12px;margin:14px 0}}
  .btn.sec{{background:#24242b;color:#f2f2f7}}
  code{{display:block;background:#0e0e11;border:1px solid #26262e;padding:10px;border-radius:8px;font-size:11px;word-break:break-all;color:#86efac;margin-top:8px}}
</style>
</head>
<body>
<div class="card">
  <h1>iPad &amp; iPhone HTTPS Trust</h1>
  <p>Installing your private LanVault Local CA lets Safari play encrypted HTTPS videos natively with zero warnings (one-time setup).</p>
  <a class="btn" href="/cert/lanvault-ca.mobileconfig">1. Download iOS / iPadOS Profile</a>
  <ol>
    <li>Tap <strong>Allow</strong> when Safari asks to download the profile.</li>
    <li>Open <strong>Settings &rarr; General &rarr; VPN &amp; Device Management</strong>, tap <strong>LanVault Local HTTPS</strong>, and tap <strong>Install</strong>.</li>
    <li>Open <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong> and toggle <strong>LanVault Local CA</strong> ON.</li>
  </ol>
  <p>Verify CA SHA-256 fingerprint matches your PC terminal:</p>
  <code>{fp}</code>
  <a class="btn sec" href="/">Back to LanVault</a>
</div>
</body>
</html>"#
    ))
}
