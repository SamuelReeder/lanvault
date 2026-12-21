use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "lanvault",
    version,
    about = "Ultra-fast, security-hardened, strictly read-only LAN media viewer for Windows and WSL"
)]
pub struct Config {
    /// Port to listen on
    #[arg(short, long, default_value_t = 8443, env = "LANVAULT_PORT")]
    pub port: u16,

    /// Bind address (0.0.0.0 binds all local interfaces; non-LAN client IPs are always rejected)
    #[arg(short, long, default_value = "0.0.0.0", env = "LANVAULT_BIND")]
    pub bind: String,

    /// Explicit root directories to share (read-only). Can be specified multiple times.
    /// If omitted, automatically exposes user media folders + mounted/external drives (media-only, system dirs blocked).
    #[arg(short = 'r', long = "root")]
    pub roots: Vec<PathBuf>,

    /// Custom access passcode (otherwise a high-entropy passcode is randomly generated on each run)
    #[arg(long, env = "LANVAULT_PASSCODE")]
    pub passcode: Option<String>,

    /// Trusted device session lifetime in days (persists across restarts)
    #[arg(long, default_value_t = 30)]
    pub session_days: u64,

    /// Optional session idle timeout in minutes (0 = disabled, stay signed in until session-days)
    #[arg(long, default_value_t = 0)]
    pub idle_mins: u64,

    /// Do not persist trusted device sessions to disk (require sign-in again after every restart)
    #[arg(long, default_value_t = false)]
    pub ephemeral_sessions: bool,

    /// Maximum in-memory thumbnail & preview cache size in MB (RAM-only, zero disk writes)
    #[arg(long, default_value_t = 160)]
    pub cache_mb: usize,

    /// Also allow viewing/downloading PDF documents in addition to media files
    #[arg(long, default_value_t = false)]
    pub include_docs: bool,

    /// Allow non-media files (sensitive OS/secret files & folders remain strictly blocked)
    #[arg(long, default_value_t = false)]
    pub all_files: bool,

    /// Disable TLS and run plain HTTP (NOT recommended; exposes traffic on your Wi-Fi)
    #[arg(long = "insecure-http", default_value_t = false)]
    pub insecure_http: bool,

    /// Override advertised LAN IP (useful when forwarding from WSL2 to Windows host)
    #[arg(long, env = "LANVAULT_ADVERTISE_IP")]
    pub advertise_ip: Option<String>,
}
