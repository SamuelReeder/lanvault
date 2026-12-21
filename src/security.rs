use axum::{
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const SESSION_COOKIE_NAME: &str = "lv_session";

/// Returns true ONLY for private local-network or loopback IP addresses.
/// Rejects public internet IPs even if the user's router accidentally port-forwards.
pub fn is_allowed_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // CGNAT / Tailscale-style local overlays (100.64.0.0/10) are NOT auto-trusted;
                // strictly RFC1918 + link-local + loopback for maximum LAN isolation.
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_allowed_lan_ip(IpAddr::V4(mapped_v4));
            }
            v6.is_loopback() || is_ipv6_ula(&v6) || is_ipv6_link_local(&v6)
        }
    }
}

fn is_ipv6_ula(v6: &Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_link_local(v6: &Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Generate a cryptographically random 256-bit hex string.
pub fn random_token_hex() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Generate an unambiguous high-entropy 12-character passcode (60 bits of entropy): XXXX-XXXX-XXXX.
pub fn generate_passcode() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 chars = 5 bits each
    let mut raw = [0u8; 12];
    OsRng.fill_bytes(&mut raw);
    let chars: Vec<char> = raw
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!(
        "{}-{}-{}",
        chars[0..4].iter().collect::<String>(),
        chars[4..8].iter().collect::<String>(),
        chars[8..12].iter().collect::<String>(),
    )
}

fn hash_secret(secret: &str) -> [u8; 32] {
    // Domain-separated SHA-256 hash; normalized only for auto-generated codes?
    // Keep exact trimming so passcodes are predictable and safe.
    let mut hasher = Sha256::new();
    hasher.update(b"lanvault-auth-v1:");
    hasher.update(secret.trim().as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_session_store_path() -> PathBuf {
    let base = dirs::config_local_dir()
        .or_else(dirs::config_dir)
        .unwrap_or_else(std::env::temp_dir);
    base.join("lanvault").join("sessions.json")
}

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub id_prefix: String,
    pub client_ip: IpAddr,
    pub user_agent: String,
    pub created_unix: u64,
    pub last_seen_unix: u64,
    pub expires_unix: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedSession {
    token_hash_hex: String,
    id_prefix: String,
    client_ip: String,
    user_agent: String,
    created_unix: u64,
    last_seen_unix: u64,
    expires_unix: u64,
}

#[derive(Serialize)]
pub struct PublicSessionInfo {
    pub id_prefix: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_unix: u64,
    pub is_current: bool,
}

struct PairingToken {
    token_hash: [u8; 32],
}

struct RateLimitEntry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

pub struct AuthManager {
    passcode_hash: [u8; 32],
    passcode_case_insensitive: bool,
    sessions: DashMap<[u8; 32], SessionInfo>,
    pairing_tokens: DashMap<String, PairingToken>,
    rate_limits: DashMap<IpAddr, RateLimitEntry>,
    session_ttl_secs: u64,
    idle_ttl_secs: Option<u64>,
    secure_cookie: bool,
    store_path: Option<PathBuf>,
}

impl AuthManager {
    pub fn new(
        passcode: &str,
        auto_generated: bool,
        session_days: u64,
        idle_mins: u64,
        secure_cookie: bool,
        persist_sessions: bool,
    ) -> Self {
        let normalized = if auto_generated {
            passcode.trim().to_uppercase().replace(['-', ' '], "")
        } else {
            passcode.trim().to_string()
        };
        let store_path = if persist_sessions {
            Some(default_session_store_path())
        } else {
            None
        };
        let mgr = Self {
            passcode_hash: hash_secret(&normalized),
            passcode_case_insensitive: auto_generated,
            sessions: DashMap::new(),
            pairing_tokens: DashMap::new(),
            rate_limits: DashMap::new(),
            session_ttl_secs: session_days.max(1) * 86_400,
            idle_ttl_secs: if idle_mins > 0 {
                Some(idle_mins * 60)
            } else {
                None
            },
            secure_cookie,
            store_path,
        };
        mgr.load_persisted_sessions();
        mgr
    }

    pub fn loaded_session_count(&self) -> usize {
        self.prune_expired();
        self.sessions.len()
    }

    fn load_persisted_sessions(&self) {
        let Some(path) = &self.store_path else {
            return;
        };
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        let Ok(list) = serde_json::from_str::<Vec<PersistedSession>>(&raw) else {
            return;
        };
        let now = now_unix();
        for item in list {
            if item.expires_unix <= now {
                continue;
            }
            if let Some(idle) = self.idle_ttl_secs {
                if now.saturating_sub(item.last_seen_unix) > idle {
                    continue;
                }
            }
            let Ok(bytes) = hex::decode(&item.token_hash_hex) else {
                continue;
            };
            if bytes.len() != 32 {
                continue;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes);
            let client_ip = item
                .client_ip
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            self.sessions.insert(
                hash,
                SessionInfo {
                    id_prefix: item.id_prefix,
                    client_ip,
                    user_agent: item.user_agent,
                    created_unix: item.created_unix,
                    last_seen_unix: item.last_seen_unix,
                    expires_unix: item.expires_unix,
                },
            );
        }
    }

    fn save_persisted_sessions(&self) {
        let Some(path) = &self.store_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let now = now_unix();
        let list: Vec<PersistedSession> = self
            .sessions
            .iter()
            .filter(|e| e.expires_unix > now)
            .map(|e| PersistedSession {
                token_hash_hex: hex::encode(e.key()),
                id_prefix: e.id_prefix.clone(),
                client_ip: e.client_ip.to_string(),
                user_agent: e.user_agent.clone(),
                created_unix: e.created_unix,
                last_seen_unix: e.last_seen_unix,
                expires_unix: e.expires_unix,
            })
            .collect();

        if let Ok(json) = serde_json::to_string_pretty(&list) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                }
                let _ = fs::rename(&tmp, path);
            }
        }
    }

    /// Issue a cryptographically random 256-bit pairing token valid for as long as the server runs
    /// (until rotated via 'p', revoked via 'r', or the server stops).
    pub fn issue_pairing_token(&self) -> String {
        self.prune_expired();
        let raw = random_token_hex();
        let token_hash = hash_secret(&raw);
        let key = hex::encode(&token_hash[..8]);
        self.pairing_tokens
            .insert(key, PairingToken { token_hash });
        raw
    }

    /// Check rate limit for an IP. Returns Err(retry_after_secs) if locked out.
    pub fn check_rate_limit(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        if let Some(entry) = self.rate_limits.get(&ip) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    return Err((until - now).as_secs().max(1));
                }
            }
        }
        Ok(())
    }

    /// Record a failed auth attempt and return progressive backoff delay in milliseconds.
    pub fn record_failure(&self, ip: IpAddr) -> u64 {
        let now = Instant::now();
        let window = Duration::from_secs(15 * 60);
        let mut entry = self.rate_limits.entry(ip).or_insert(RateLimitEntry {
            failures: 0,
            window_start: now,
            locked_until: None,
        });

        if now.duration_since(entry.window_start) > window {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }

        entry.failures += 1;
        let fails = entry.failures;
        if fails >= 5 {
            let lock_mins = if fails >= 10 { 30 } else { 15 };
            entry.locked_until = Some(now + Duration::from_secs(lock_mins * 60));
            eprintln!(
                "[SECURITY] IP {} locked out for {} min after {} failed login attempts",
                ip, lock_mins, fails
            );
        }
        // Progressive delay: 250ms, 500ms, 1000ms, 2000ms, 4000ms
        250u64.saturating_mul(1u64 << (fails.min(5) - 1))
    }

    pub fn clear_failures(&self, ip: IpAddr) {
        self.rate_limits.remove(&ip);
    }

    pub fn verify_passcode(&self, candidate: &str) -> bool {
        let normalized = if self.passcode_case_insensitive {
            candidate.trim().to_uppercase().replace(['-', ' '], "")
        } else {
            candidate.trim().to_string()
        };
        let candidate_hash = hash_secret(&normalized);
        bool::from(candidate_hash.ct_eq(&self.passcode_hash))
    }

    /// Verify an active pairing token (reusable across devices while the server is running).
    pub fn verify_pairing_token(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        if trimmed.len() != 64 {
            return false;
        }
        let candidate_hash = hash_secret(trimmed);
        let key = hex::encode(&candidate_hash[..8]);
        if let Some(entry) = self.pairing_tokens.get(&key) {
            return bool::from(candidate_hash.ct_eq(&entry.token_hash));
        }
        false
    }

    pub fn create_session(&self, ip: IpAddr, user_agent: String) -> String {
        self.prune_expired();
        let raw_token = random_token_hex();
        let token_hash = hash_secret(&raw_token);
        let now = now_unix();
        let expires_unix = now.saturating_add(self.session_ttl_secs);
        let id_prefix = raw_token[..8].to_string();
        let clean_ua: String = user_agent
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();

        println!(
            "[AUTH] Trusted device authorized: ip={} device=\"{}\" session={}...",
            ip,
            summarize_ua(&clean_ua),
            id_prefix
        );

        self.sessions.insert(
            token_hash,
            SessionInfo {
                id_prefix,
                client_ip: ip,
                user_agent: clean_ua,
                created_unix: now,
                last_seen_unix: now,
                expires_unix,
            },
        );
        self.save_persisted_sessions();
        raw_token
    }

    pub fn validate_session(&self, raw_token: &str, client_ip: IpAddr) -> Option<SessionInfo> {
        if raw_token.len() != 64 {
            return None;
        }
        let token_hash = hash_secret(raw_token);
        let now = now_unix();

        let mut entry = self.sessions.get_mut(&token_hash)?;
        let expired = now > entry.expires_unix
            || self
                .idle_ttl_secs
                .map(|idle| now.saturating_sub(entry.last_seen_unix) > idle)
                .unwrap_or(false);
        if expired {
            drop(entry);
            self.sessions.remove(&token_hash);
            self.save_persisted_sessions();
            return None;
        }

        // Update current LAN IP cleanly across DHCP renewals (global middleware still enforces private LAN-only IPs)
        let ip_changed = entry.client_ip != client_ip;
        let seen_stale = now.saturating_sub(entry.last_seen_unix) >= 3600;
        entry.client_ip = client_ip;
        entry.last_seen_unix = now;
        let cloned = entry.clone();
        drop(entry);

        if ip_changed || seen_stale {
            self.save_persisted_sessions();
        }
        Some(cloned)
    }

    pub fn revoke_session(&self, raw_token: &str) {
        if raw_token.len() == 64 {
            let token_hash = hash_secret(raw_token);
            if self.sessions.remove(&token_hash).is_some() {
                self.save_persisted_sessions();
            }
        }
    }

    pub fn revoke_all_sessions(&self) -> usize {
        let count = self.sessions.len();
        self.sessions.clear();
        self.pairing_tokens.clear();
        self.save_persisted_sessions();
        count
    }

    pub fn active_sessions(&self, current_raw: Option<&str>) -> Vec<PublicSessionInfo> {
        self.prune_expired();
        let current_hash = current_raw.filter(|t| t.len() == 64).map(hash_secret);
        self.sessions
            .iter()
            .map(|entry| PublicSessionInfo {
                id_prefix: entry.id_prefix.clone(),
                client_ip: entry.client_ip.to_string(),
                user_agent: summarize_ua(&entry.user_agent),
                created_unix: entry.created_unix,
                is_current: current_hash.map(|h| h == *entry.key()).unwrap_or(false),
            })
            .collect()
    }

    pub fn build_set_cookie(&self, raw_token: &str) -> String {
        let max_age = self.session_ttl_secs;
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        format!(
            "{}={}; HttpOnly{}; SameSite=Strict; Path=/; Max-Age={}",
            SESSION_COOKIE_NAME, raw_token, secure, max_age
        )
    }

    pub fn build_clear_cookie(&self) -> String {
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        format!(
            "{}=; HttpOnly{}; SameSite=Strict; Path=/; Max-Age=0",
            SESSION_COOKIE_NAME, secure
        )
    }

    fn prune_expired(&self) {
        let now = now_unix();
        let before = self.sessions.len();
        self.sessions.retain(|_, s| {
            let within_max = now <= s.expires_unix;
            let within_idle = self
                .idle_ttl_secs
                .map(|idle| now.saturating_sub(s.last_seen_unix) <= idle)
                .unwrap_or(true);
            within_max && within_idle
        });
        if self.sessions.len() != before {
            self.save_persisted_sessions();
        }
    }
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some(rest) = trimmed.strip_prefix(SESSION_COOKIE_NAME) {
                    if let Some(token) = rest.strip_prefix('=') {
                        return Some(token.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

/// Basic CSRF verification for POST auth endpoints: reject cross-site origins.
pub fn verify_same_origin(headers: &HeaderMap) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if sfs != "same-origin" && sfs != "none" {
            return false;
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let expected_https = format!("https://{host}");
            let expected_http = format!("http://{host}");
            if origin != expected_https && origin != expected_http {
                return false;
            }
        }
    }
    true
}

pub fn summarize_ua(ua: &str) -> String {
    let lower = ua.to_lowercase();
    if lower.contains("ipad") {
        "iPad".to_string()
    } else if lower.contains("iphone") {
        "iPhone".to_string()
    } else if lower.contains("macintosh") && lower.contains("mobile") {
        "iPadOS Safari".to_string()
    } else if lower.contains("android") {
        "Android".to_string()
    } else if lower.contains("macintosh") {
        "macOS Browser".to_string()
    } else if lower.contains("windows") {
        "Windows Browser".to_string()
    } else if lower.contains("linux") {
        "Linux Browser".to_string()
    } else if ua.is_empty() {
        "Unknown Device".to_string()
    } else {
        ua.chars().take(48).collect()
    }
}

/// Global security middleware:
/// 1. Enforces private LAN-only client IPs (drops public IPs immediately)
/// 2. Strictly enforces read-only HTTP methods (only GET, HEAD, and auth POST)
/// 3. Attaches hardened security headers to every response
pub async fn security_guard_middleware(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // 1. Strict LAN-only IP check
    if !is_allowed_lan_ip(addr.ip()) {
        eprintln!("[SECURITY] Blocked non-LAN IP: {}", addr.ip());
        return (StatusCode::FORBIDDEN, "Forbidden: LAN access only").into_response();
    }

    // 2. Strict read-only HTTP method enforcement
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let method_allowed = match method {
        Method::GET | Method::HEAD => true,
        Method::POST => {
            path == "/api/auth/login"
                || path == "/api/auth/pair"
                || path == "/api/auth/logout"
                || path == "/api/auth/revoke-others"
        }
        _ => false,
    };

    if !method_allowed {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            "Read-only server: write methods are permanently disabled",
        )
            .into_response();
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    // 3. Hardened security headers
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("x-read-only-vault"),
        HeaderValue::from_static("1"),
    );

    // Apply CSP unless the handler already set a stricter sandbox CSP (e.g. for SVG)
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        );
    }

    resp
}

/// Auth middleware protecting all /api/* data endpoints (excludes /api/auth/* and /api/status).
pub async fn require_auth_middleware(
    axum::extract::State(auth): axum::extract::State<Arc<AuthManager>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let token = extract_session_cookie(req.headers());
    match token.and_then(|t| auth.validate_session(&t, addr.ip())) {
        Some(_session) => next.run(req).await,
        None => (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
            axum::Json(serde_json::json!({
                "error": "unauthorized",
                "message": "Authentication required"
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_token_is_reusable_until_revoked() {
        let auth = AuthManager::new("TEST-1234-ABCD", true, 30, 0, true, false);
        let tok = auth.issue_pairing_token();
        assert!(auth.verify_pairing_token(&tok));
        assert!(auth.verify_pairing_token(&tok));
        assert!(auth.verify_pairing_token(&tok));
        assert!(!auth.verify_pairing_token("0000000000000000000000000000000000000000000000000000000000000000"));
        auth.revoke_all_sessions();
        assert!(!auth.verify_pairing_token(&tok));
    }
}
