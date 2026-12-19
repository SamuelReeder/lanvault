use local_ip_address::list_afinet_netifas;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

pub struct TlsMaterial {
    pub leaf_cert_pem: Vec<u8>,
    pub leaf_key_pem: Vec<u8>,
    pub ca_cert_der: Vec<u8>,
    pub ca_fingerprint_sha256: String,
}

/// Detect all non-loopback local LAN IPv4 addresses (prioritizing private RFC1918 Wi-Fi/Ethernet IPs).
pub fn detect_lan_ips() -> Vec<IpAddr> {
    let mut preferred = Vec::new();
    let mut others = Vec::new();

    if let Ok(ifaces) = list_afinet_netifas() {
        for (name, ip) in ifaces {
            if ip.is_loopback() {
                continue;
            }
            if let IpAddr::V4(v4) = ip {
                if v4.is_link_local() {
                    continue;
                }
                let lower = name.to_lowercase();
                let is_virtual = lower.contains("vethernet")
                    || lower.contains("docker")
                    || lower.contains("wsl")
                    || lower.contains("vmware")
                    || lower.contains("virtualbox")
                    || lower.contains("tailscale")
                    || lower.contains("loopback");
                if v4.is_private() && !is_virtual {
                    preferred.push(ip);
                } else if v4.is_private() {
                    others.push(ip);
                }
            }
        }
    }

    preferred.extend(others);
    preferred.sort_by_key(|ip| match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Prefer 192.168.x.x, then 10.x.x.x, then 172.16-31.x.x
            if o[0] == 192 && o[1] == 168 {
                (0u8, o)
            } else if o[0] == 10 {
                (1u8, o)
            } else {
                (2u8, o)
            }
        }
        IpAddr::V6(_) => (3u8, [0; 4]),
    });
    preferred.dedup();
    preferred
}

pub fn is_wsl() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(v) = fs::read_to_string("/proc/version") {
            let lower = v.to_lowercase();
            return lower.contains("microsoft") || lower.contains("wsl");
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn cert_storage_dir() -> PathBuf {
    let base = dirs::config_local_dir()
        .or_else(dirs::config_dir)
        .unwrap_or_else(std::env::temp_dir);
    base.join("lanvault").join("certs")
}

#[cfg(unix)]
fn restrict_file_perms(path: &Path, is_dir: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if is_dir { 0o700 } else { 0o600 };
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict_file_perms(_path: &Path, _is_dir: bool) {}

/// Load or generate a persistent local Root CA (so iPad/iPhone only ever needs to trust it ONCE),
/// and issue a fresh leaf TLS certificate covering all current LAN IPs + hostname.local.
pub fn load_or_generate_tls(extra_ips: &[IpAddr]) -> Result<TlsMaterial, String> {
    let cert_dir = cert_storage_dir();
    fs::create_dir_all(&cert_dir).map_err(|e| format!("create cert dir: {e}"))?;
    restrict_file_perms(&cert_dir, true);

    let ca_cert_path = cert_dir.join("lanvault-ca.pem");
    let ca_key_path = cert_dir.join("lanvault-ca-key.pem");

    let (ca_key, ca_rcgen_cert, ca_cert_pem_str) = if ca_cert_path.exists() && ca_key_path.exists() {
        let key_pem = fs::read_to_string(&ca_key_path).map_err(|e| format!("read CA key: {e}"))?;
        let cert_pem =
            fs::read_to_string(&ca_cert_path).map_err(|e| format!("read CA cert: {e}"))?;
        let key = KeyPair::from_pem(&key_pem).map_err(|e| format!("parse CA key: {e}"))?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .map_err(|e| format!("parse CA cert: {e}"))?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("rebuild CA cert: {e}"))?;
        (key, cert, cert_pem)
    } else {
        let key = KeyPair::generate().map_err(|e| format!("generate CA key: {e}"))?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        let host = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "PC".to_string());
        dn.push(DnType::CommonName, format!("LanVault Local CA ({host})"));
        dn.push(DnType::OrganizationName, "LanVault Private LAN");
        params.distinguished_name = dn;
        params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);

        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("self-sign CA: {e}"))?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();

        fs::write(&ca_cert_path, &cert_pem).map_err(|e| format!("write CA cert: {e}"))?;
        fs::write(&ca_key_path, &key_pem).map_err(|e| format!("write CA key: {e}"))?;
        restrict_file_perms(&ca_key_path, false);

        (key, cert, cert_pem)
    };

    let ca_cert_der = pem_to_der(&ca_cert_pem_str)
        .unwrap_or_else(|| ca_rcgen_cert.der().to_vec());

    // Compute SHA-256 fingerprint of CA cert for user verification
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&ca_cert_der);
    let ca_fingerprint_sha256 = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    // Issue leaf certificate valid for 90 days (regenerated every startup with current LAN IPs)
    let leaf_key = KeyPair::generate().map_err(|e| format!("generate leaf key: {e}"))?;
    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "LanVault Local Server");
    leaf_dn.push(DnType::OrganizationName, "LanVault Private LAN");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    leaf_params.not_after = OffsetDateTime::now_utc() + Duration::days(90);

    let mut sans: Vec<SanType> = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::IpAddress(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    ];
    if let Ok(name) = "localhost".try_into() {
        sans.push(SanType::DnsName(name));
    }
    if let Ok(host) = hostname::get().and_then(|h| {
        h.into_string()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "utf8"))
    }) {
        let clean = host.trim().to_lowercase();
        if !clean.is_empty() {
            if let Ok(name) = format!("{clean}.local").try_into() {
                sans.push(SanType::DnsName(name));
            }
        }
    }

    let mut all_ips = detect_lan_ips();
    for ip in extra_ips {
        if !all_ips.contains(ip) {
            all_ips.push(*ip);
        }
    }
    for ip in all_ips {
        sans.push(SanType::IpAddress(ip));
    }
    leaf_params.subject_alt_names = sans;

    // Sign leaf using the persisted CA cert & key
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_rcgen_cert, &ca_key)
        .map_err(|e| format!("sign leaf cert: {e}"))?;

    // Full chain: leaf + CA cert so clients can validate the chain immediately
    let mut full_chain = leaf_cert.pem();
    if !full_chain.ends_with('\n') {
        full_chain.push('\n');
    }
    full_chain.push_str(&ca_cert_pem_str);

    Ok(TlsMaterial {
        leaf_cert_pem: full_chain.into_bytes(),
        leaf_key_pem: leaf_key.serialize_pem().into_bytes(),
        ca_cert_der,
        ca_fingerprint_sha256,
    })
}

fn pem_to_der(pem_str: &str) -> Option<Vec<u8>> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem_str.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if in_block {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return None;
    }
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Generate an Apple iOS/iPadOS .mobileconfig profile containing ONLY the public Root CA certificate.
/// Installing this profile and enabling Full Trust lets iOS Safari play HTTPS videos natively with zero warnings.
pub fn build_ios_mobileconfig(ca_cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let b64 = base64_encode(ca_cert_der);
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "PC".to_string());
    let safe_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    // Derive unique per-CA deterministic UUIDs so multiple LanVault hosts never collide on one iPad/iPhone
    let digest = Sha256::digest(ca_cert_der);
    let uuid_from = |bytes: &[u8]| -> String {
        format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-4{:01X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5],
            bytes[6] & 0x0F, bytes[7],
            (bytes[8] & 0x3F) | 0x80, bytes[9],
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )
    };
    let profile_uuid = uuid_from(&digest[0..16]);
    let cert_uuid = uuid_from(&digest[16..32]);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>lanvault-ca.cer</string>
      <key>PayloadContent</key>
      <data>{b64}</data>
      <key>PayloadDescription</key>
      <string>Trusts your personal LanVault server on your local Wi-Fi network.</string>
      <key>PayloadDisplayName</key>
      <string>LanVault Local CA ({safe_host})</string>
      <key>PayloadIdentifier</key>
      <string>local.lanvault.ca.{safe_host}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{cert_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the local Root CA certificate for your private read-only LanVault media server so iPad and iPhone can stream encrypted HTTPS video smoothly.</string>
  <key>PayloadDisplayName</key>
  <string>LanVault Local HTTPS ({safe_host})</string>
  <key>PayloadIdentifier</key>
  <string>local.lanvault.profile.{safe_host}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
