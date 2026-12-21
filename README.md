# LanVault

**LanVault** is a blazing-fast, security-hardened, strictly **read-only** LAN media viewer written in Rust with an embedded, touch-optimized Web UI for **iPad**, **iPhone**, and mobile/desktop browsers.

Browse, watch, preview, search, sort, and download media across your PC and attached external drives over encrypted HTTPS on your local Wi-Fi — with zero write access, zero cloud dependencies, and zero unauthorized LAN access.

---

## Features

- **Strictly Read-Only by Architecture**: No upload, edit, rename, move, or delete endpoints or write filesystem calls exist in the media engine. Non-GET/HEAD methods (except auth login/logout) return `405 Method Not Allowed`.
- **HTTPS (TLS 1.3 / 1.2) by Default**: Auto-generates a local ECDSA P-256 Root CA and a fresh leaf certificate covering your PC's current LAN IPs. Includes a one-tap `/trust` Apple `.mobileconfig` profile (public Root CA only) so iPad/iPhone Safari streams encrypted `<video>` natively with zero warnings.
- **Zero Unauthorized Access**:
  - Generates a cryptographically random 60-bit passcode (`XXXX-XXXX-XXXX`) and a **256-bit QR pairing code** in the terminal on startup (uses a URL `#fragment` so the pairing token never touches HTTP logs or referrers, stays valid while the server is running so you can pair multiple devices, and rotates automatically on restart or when pressing `r`).
  - Uses 256-bit `HttpOnly; Secure; SameSite=Strict` session cookies persisted as SHA-256 hashes only in your local config folder (`%LOCALAPPDATA%\lanvault\sessions.json` / `~/.config/lanvault/sessions.json`), so already-authenticated iPads and iPhones stay signed in across server restarts for 30 days (configurable via `--session-days`, or opt into RAM-only via `--ephemeral-sessions`).
  - Per-IP brute-force protection (progressive delay + 15-minute lockout after 5 failed attempts).
  - Live PC terminal kill-switches (`p` new QR, `r` revoke all trusted devices immediately, `d` rescan drives, `s` list connected devices, `q` / `Ctrl+C` quit cleanly while preserving trusted devices).
- **Private LAN-Only Firewall**: Drops any connection from a non-private/public IP with `403 Forbidden`.
- **Media-Only & Sensitive Path Protection**: Exposes only photos, videos, and audio by default (`--include-docs` adds PDFs). Blocks path traversal, symlinks, Windows ADS/reserved names, and OS/credential locations (`Windows`, `AppData`, `.ssh`, `.gnupg`, `.aws`, `.git`, `.env`, keys, executables).
- **Navigation Bar Press Previews**:
  - **Video Timeline Navigation Bar**: Press, touch-drag, or hover anywhere on the seek bar to pop up a live frame thumbnail + timestamp directly above your finger (uses `ffmpeg` 5x5 storyboard sprites when `ffmpeg` is on `PATH`, and automatically falls back to a zero-dependency native canvas previewer when `ffmpeg` is absent).
  - **Top Breadcrumb & Drive Navigation Bar**: Press-and-hold (or tap the current breadcrumb / eye button) on any drive or folder to open an instant **Folder Peek Preview** with item counts, total size, subfolders, and live clickable thumbnails.
  - **Split Quick-Preview & Filmstrip Bar**: Toggle the split preview pane on iPad/desktop or scrub across the lightbox bottom filmstrip.
- **Full Sorting, Filtering & Fast Search**:
  - Natural alphanumeric Name sort (`IMG_2` before `IMG_10`), Date Modified, Date Created, Size, Type, and Shuffle (Asc/Desc, Folders First toggle).
  - Instant in-folder filtering + deep recursive search across the current folder or **All Drives & External Storage**, with media-type and minimum-size filters.
- **Windows, WSL & External Drives**:
  - Automatically discovers mounted drives and external USB storage on Windows (Win32 drive enumeration with volume labels & capacity) and WSL/Linux (`/mnt/*`, `/media/*`, `/run/media/*`). Hot-plug new drives anytime and tap **↻ Scan**.
- **Built for Speed**:
  - Zero-copy HTTP `206 Partial Content` Range streaming (Safari AVPlayer compliant).
  - Pure-Rust EXIF-aware thumbnailing cached in a bounded **RAM-only LRU cache** (zero disk writes) with `ETag` `304` responses, Gzip JSON compression, and batched lazy-loaded UI rendering.

---

## Build From Source

Requires [Rust](https://rustup.rs/) (1.80+). Optional: install `ffmpeg` / `ffprobe` on `PATH` for server-side video poster thumbnails and instant 5x5 storyboard sprites.

```bash
git clone https://github.com/SamuelReeder/lanvault.git
cd lanvault
cargo build --release
```

The standalone single binary is output to:
- **Windows**: `target\release\lanvault.exe`
- **WSL / Linux / macOS**: `target/release/lanvault`

*(Tip for building both Windows and WSL binaries in the same clone: inside WSL, run `CARGO_TARGET_DIR=/tmp/lanvault-wsl-target cargo build --release` to build on Linux ext4 at full speed.)*

---

## Quick Start

### Windows
```powershell
.\target\release\lanvault.exe
```
Restrict to specific directories if desired:
```powershell
.\target\release\lanvault.exe --root D:\Photos --root E:\ExternalMedia
```
If Windows Defender Firewall blocks your iPad on your home Wi-Fi, run in an elevated PowerShell to allow **Private LocalSubnet ONLY** (blocked on Public Wi-Fi):
```powershell
.\scripts\allow-firewall-private.ps1
```

### WSL / Linux / macOS
```bash
./target/release/lanvault
```
If running inside **WSL2** with default NAT networking (not `networkingMode=mirrored`), run from an elevated Windows PowerShell to forward port `8443` strictly on your Private LocalSubnet:
```powershell
.\scripts\wsl-lan-bridge.ps1
```
Then launch inside WSL with `--advertise-ip <YOUR_WINDOWS_LAN_IP>`.

### iPad & iPhone First-Time HTTPS Setup
1. Scan the QR code printed in your PC terminal (or open `https://<LAN-IP>:8443` in Safari and enter the passcode).
2. For smooth encrypted Safari `<video>` playback, tap **iPad / iPhone HTTPS Video Setup** (`/trust`), download & install the profile in *Settings → General → VPN & Device Management*, and enable **LanVault Local CA** in *Settings → General → About → Certificate Trust Settings*.

---

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `-p, --port <PORT>` | `8443` | TCP port to listen on (`LANVAULT_PORT`) |
| `-b, --bind <ADDR>` | `0.0.0.0` | Interface to bind (non-LAN client IPs are always rejected) |
| `-r, --root <DIR>` | *(auto)* | Explicit read-only root directory (repeatable) |
| `--passcode <CODE>` | *(random)* | Custom access passcode (`LANVAULT_PASSCODE`) |
| `--session-days <N>` | `30` | Trusted device session lifetime in days (persists across restarts) |
| `--idle-mins <N>` | `0` | Optional idle timeout in minutes (`0` = disabled) |
| `--ephemeral-sessions` | `false` | Keep sessions RAM-only (require re-login after every restart) |
| `--cache-mb <MB>` | `160` | Max RAM-only thumbnail & sprite cache size |
| `--include-docs` | `false` | Also allow viewing/downloading PDF files |
| `--all-files` | `false` | Allow non-media files (sensitive OS/secret files stay blocked) |
| `--advertise-ip <IP>` | *(auto)* | Override LAN IP in QR code & TLS SAN (for WSL2 portproxy) |
| `--insecure-http` | `false` | Disable TLS (not recommended; unencrypted on Wi-Fi) |

---

## Security Notes

- Your generated local Root CA private key is stored **locally on your machine only** (`%LOCALAPPDATA%\lanvault\certs` on Windows, `~/.config/lanvault/certs` with `0600` permissions on Linux/WSL/macOS) and is never served over the network.
- Only the **public** Root CA certificate is served at `/cert/lanvault-ca.mobileconfig` and `/cert/lanvault-ca.cer`, and its SHA-256 fingerprint is printed in your terminal so you can verify it before trusting.
- Never expose LanVault to the public internet; it is designed strictly for private local networks.

## License

[MIT](LICENSE)
