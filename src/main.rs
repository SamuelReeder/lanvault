mod api;
mod config;
mod fs_vault;
mod media;
mod security;
mod tls;
mod web;
#[cfg(windows)]
mod win_thumb;

use api::{AppState, build_router};
use axum::middleware;
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use config::Config;
use fs_vault::VaultFs;
use media::MediaEngine;
use qrcode::{QrCode, render::unicode};
use security::{AuthManager, generate_passcode, security_guard_middleware};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tls::{detect_lan_ips, is_wsl, load_or_generate_tls};
use tower_http::compression::CompressionLayer;

#[cfg(windows)]
fn suppress_windows_drive_dialogs() {
    use windows_sys::Win32::System::Diagnostics::Debug::SetErrorMode;
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    }
}

fn print_qr(url: &str) {
    if let Ok(code) = QrCode::new(url.as_bytes()) {
        let rendered = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build();
        println!("{rendered}");
    }
}

#[tokio::main]
async fn main() {
    #[cfg(windows)]
    suppress_windows_drive_dialogs();

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = Config::parse();

    let (passcode, auto_generated) = match &cfg.passcode {
        Some(p) if !p.trim().is_empty() => (p.trim().to_string(), false),
        _ => (generate_passcode(), true),
    };

    let mut lan_ips = detect_lan_ips();
    let mut extra_ips: Vec<IpAddr> = Vec::new();
    if let Some(adv) = &cfg.advertise_ip {
        if let Ok(parsed) = adv.parse::<IpAddr>() {
            extra_ips.push(parsed);
            if !lan_ips.contains(&parsed) {
                lan_ips.insert(0, parsed);
            }
        }
    }

    let primary_ip = lan_ips
        .first()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let tls_enabled = !cfg.insecure_http;
    let (rustls_cfg, ca_cert_der, ca_fingerprint) = if tls_enabled {
        match load_or_generate_tls(&extra_ips) {
            Ok(mat) => {
                let rcfg = RustlsConfig::from_pem(mat.leaf_cert_pem, mat.leaf_key_pem)
                    .await
                    .expect("failed to build rustls config");
                (
                    Some(rcfg),
                    Some(Arc::new(mat.ca_cert_der)),
                    Some(mat.ca_fingerprint_sha256),
                )
            }
            Err(e) => {
                eprintln!("[ERROR] Failed to initialize TLS certificates: {e}");
                std::process::exit(1);
            }
        }
    } else {
        eprintln!("[WARNING] Running in --insecure-http mode! Traffic is NOT encrypted on your Wi-Fi.");
        (None, None, None)
    };

    let auth = Arc::new(AuthManager::new(
        &passcode,
        auto_generated,
        cfg.session_days,
        cfg.idle_mins,
        tls_enabled,
        !cfg.ephemeral_sessions,
    ));

    let vault = Arc::new(VaultFs::new(
        cfg.roots.clone(),
        cfg.include_docs,
        cfg.all_files,
    ));

    let media = Arc::new(MediaEngine::new(cfg.cache_mb));

    let host_os = if cfg!(windows) {
        "Windows"
    } else if is_wsl() {
        "WSL (Linux)"
    } else {
        "Linux/macOS"
    };

    let state = AppState {
        auth: auth.clone(),
        vault: vault.clone(),
        media: media.clone(),
        tls_enabled,
        ca_cert_der,
        ca_fingerprint: ca_fingerprint.clone(),
        host_os,
    };

    let app = build_router(state)
        .layer(CompressionLayer::new())
        .layer(middleware::from_fn(security_guard_middleware));

    let bind_ip: IpAddr = cfg
        .bind
        .parse()
        .unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = SocketAddr::new(bind_ip, cfg.port);
    let scheme = if tls_enabled { "https" } else { "http" };
    let primary_url = format!("{scheme}://{primary_ip}:{}", cfg.port);
    let pair_token = auth.issue_pairing_token();
    let pair_url = format!("{primary_url}/pair#{pair_token}");

    println!("\n================================================================");
    println!("  LanVault v{}  [READ-ONLY LAN MEDIA VAULT]", env!("CARGO_PKG_VERSION"));
    println!("================================================================");
    println!("  Platform   : {}", host_os);
    println!(
        "  Security   : {} | Strictly Read-Only | Private LAN IPs Only",
        if tls_enabled {
            "HTTPS (TLS 1.3/1.2)"
        } else {
            "HTTP (INSECURE)"
        }
    );
    println!(
        "  Filter     : {}",
        if cfg.all_files {
            "All non-sensitive files (system & secret paths blocked)"
        } else if cfg.include_docs {
            "Media + PDFs only (system & secret paths blocked)"
        } else {
            "Media only (photos, videos, audio; system & secret paths blocked)"
        }
    );
    println!(
        "  Previews   : RAM cache {} MB | thumbnails: {}",
        cfg.cache_mb,
        if media.has_ffmpeg() {
            "images + ffmpeg video posters & 5x5 storyboard sprites"
        } else if cfg!(windows) {
            "images + native Windows Shell video/HEIC thumbnails + client scrub previews"
        } else {
            "images + client-side video posters & scrub previews"
        }
    );
    println!(
        "  Sessions   : {} trusted device(s) remembered (lifetime {}d{})",
        auth.loaded_session_count(),
        cfg.session_days,
        if cfg.ephemeral_sessions {
            ", ephemeral"
        } else {
            ", persistent across restarts"
        }
    );
    if let Some(fp) = &ca_fingerprint {
        println!("  CA SHA-256 : {}", fp);
    }

    println!("\n  Mounted Roots (Read-Only):");
    let roots = vault.list_roots();
    if roots.is_empty() {
        println!("    (none found — pass --root <path>)");
    } else {
        for r in &roots {
            let tag = if r.is_removable { " [EXTERNAL]" } else { "" };
            println!("    - {:<24} -> {}{}", r.label, r.path.display(), tag);
        }
    }

    println!("\n  Connect from iPad / iPhone (same Wi-Fi):");
    println!("    URL      : {primary_url}");
    if tls_enabled {
        println!("    iOS Cert : {primary_url}/trust  (one-time HTTPS video trust profile)");
    }
    for ip in lan_ips.iter().skip(1) {
        println!("    Alt URL  : {scheme}://{ip}:{}", cfg.port);
    }
    println!("\n  Access Passcode : {passcode}");
    println!("  Scan QR on iPad/iPhone (valid while LanVault is running):\n");
    print_qr(&pair_url);

    if is_wsl() {
        println!("  [WSL2 TIP] If your iPad cannot reach the WSL IP directly:");
        println!("    Run scripts\\wsl-lan-bridge.ps1 in an elevated Windows PowerShell");
        println!("    (or run the native Windows lanvault.exe directly for zero-config LAN!).");
        println!("    When bridging, pass --advertise-ip <WINDOWS_WIFI_IP>.\n");
    }

    println!("  Terminal Controls: [p] New QR  [r] Revoke all sessions  [d] Rescan drives  [s] Sessions  [q] Quit");
    println!("================================================================\n");

    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    let auth_cli = auth.clone();
    let vault_cli = vault.clone();
    let primary_url_cli = primary_url.clone();

    // Interactive terminal command loop
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            match line.trim().to_lowercase().as_str() {
                "p" | "pair" | "qr" => {
                    let tok = auth_cli.issue_pairing_token();
                    let url = format!("{primary_url_cli}/pair#{tok}");
                    println!("\n[PAIR] Fresh QR code (valid while LanVault is running):\n");
                    print_qr(&url);
                }
                "r" | "revoke" => {
                    let n = auth_cli.revoke_all_sessions();
                    println!("[SECURITY] Revoked {n} active session(s) and cleared pairing tokens.");
                }
                "d" | "drives" => {
                    let list = vault_cli.refresh_roots();
                    println!("[DRIVES] Rescanned {} root(s):", list.len());
                    for r in &list {
                        println!("  - {} -> {}", r.label, r.path.display());
                    }
                }
                "s" | "status" => {
                    let sessions = auth_cli.active_sessions(None);
                    println!("[STATUS] Active connected devices: {}", sessions.len());
                    for s in sessions {
                        println!("  - {}... | {} | {}", s.id_prefix, s.client_ip, s.user_agent);
                    }
                }
                "q" | "quit" | "exit" => {
                    println!("[SHUTDOWN] Stopping LanVault (trusted devices remain remembered; press 'r' before quitting to revoke all)...");
                    shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(2)));
                    break;
                }
                "" => {}
                _ => {
                    println!("Commands: [p] New QR | [r] Revoke all | [d] Rescan drives | [s] Sessions | [q] Quit");
                }
            }
        }
    });

    // Ctrl+C handler
    let ctrlc_handle = handle.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\n[SHUTDOWN] Ctrl+C received — stopping LanVault (trusted devices remain remembered)...");
            ctrlc_handle.graceful_shutdown(Some(std::time::Duration::from_secs(2)));
        }
    });

    let service = app.into_make_service_with_connect_info::<SocketAddr>();

    let res = if let Some(rcfg) = rustls_cfg {
        axum_server::bind_rustls(addr, rcfg)
            .handle(handle)
            .serve(service)
            .await
    } else {
        axum_server::bind(addr)
            .handle(handle)
            .serve(service)
            .await
    };

    if let Err(e) = res {
        eprintln!("[ERROR] Server exited with error: {e}");
        std::process::exit(1);
    }
}
