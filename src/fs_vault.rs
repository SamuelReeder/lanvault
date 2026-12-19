use natord::compare_ignore_case;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::{Instant, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Clone, Debug, Serialize)]
pub struct RootInfo {
    pub id: String,
    pub label: String,
    pub kind: String, // "folder" | "drive" | "external" | "wsl"
    #[serde(skip_serializing)]
    pub path: PathBuf,
    #[serde(skip_serializing)]
    pub canonical_path: PathBuf,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub is_removable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Dir,
    Image,
    Video,
    Audio,
    Doc,
    Other,
}

impl MediaKind {
    pub fn sort_rank(self) -> u8 {
        match self {
            MediaKind::Dir => 0,
            MediaKind::Video => 1,
            MediaKind::Image => 2,
            MediaKind::Audio => 3,
            MediaKind::Doc => 4,
            MediaKind::Other => 5,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MediaEntry {
    pub name: String,
    pub rel_path: String,
    pub root_id: String,
    pub kind: MediaKind,
    pub ext: String,
    pub mime: String,
    pub size: u64,
    pub modified: u64,
    pub created: u64,
    pub is_dir: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ListingResponse {
    pub root_id: String,
    pub root_label: String,
    pub rel_path: String,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub entries: Vec<MediaEntry>,
    pub total_entries: usize,
    pub counts: KindCounts,
}

#[derive(Clone, Debug, Serialize)]
pub struct BreadcrumbItem {
    pub name: String,
    pub rel_path: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct KindCounts {
    pub dirs: usize,
    pub images: usize,
    pub videos: usize,
    pub audio: usize,
    pub docs: usize,
    pub other: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct FolderPeekResponse {
    pub root_id: String,
    pub rel_path: String,
    pub name: String,
    pub counts: KindCounts,
    pub total_size: u64,
    pub sample_media: Vec<MediaEntry>,
    pub subfolders: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortBy {
    #[default]
    Name,
    Size,
    Modified,
    Created,
    Type,
    Random,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

/// Sensitive system, credential, and metadata directories ALWAYS blocked even when sharing a full drive.
const BLOCKED_DIR_NAMES: &[&str] = &[
    "windows",
    "programdata",
    "system volume information",
    "$recycle.bin",
    "$winreagent",
    "recovery",
    "perflogs",
    "msocache",
    "config.msi",
    "appdata",
    ".ssh",
    ".gnupg",
    ".gpg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config",
    ".local",
    ".git",
    ".npm",
    ".cargo",
    ".rustup",
    "node_modules",
    "proc",
    "sys",
    "dev",
    "etc",
    "boot",
    "root",
    "var",
    "usr",
    "bin",
    "sbin",
    "lib",
    "lib64",
    "run",
    "lost+found",
];

/// Sensitive filenames / extensions blocked as defense-in-depth.
const BLOCKED_FILE_NAMES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
    "ntuser.dat",
    "usrclass.dat",
    "desktop.ini",
    "thumbs.db",
    ".ds_store",
    ".env",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
    "known_hosts",
    "credentials",
    "shadow",
    "passwd",
];

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

pub struct VaultFs {
    explicit_roots: Vec<PathBuf>,
    roots: RwLock<Vec<RootInfo>>,
    include_docs: bool,
    all_files: bool,
}

impl VaultFs {
    pub fn new(explicit_roots: Vec<PathBuf>, include_docs: bool, all_files: bool) -> Self {
        let vault = Self {
            explicit_roots,
            roots: RwLock::new(Vec::new()),
            include_docs,
            all_files,
        };
        vault.refresh_roots();
        vault
    }

    /// Re-scan roots (including hot-plugged external USB drives on Windows & WSL).
    pub fn refresh_roots(&self) -> Vec<RootInfo> {
        let discovered = if !self.explicit_roots.is_empty() {
            discover_explicit_roots(&self.explicit_roots)
        } else {
            discover_auto_roots()
        };
        if let Ok(mut guard) = self.roots.write() {
            *guard = discovered.clone();
        }
        discovered
    }

    pub fn list_roots(&self) -> Vec<RootInfo> {
        self.roots
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn get_root(&self, root_id: &str) -> Option<RootInfo> {
        self.roots
            .read()
            .ok()?
            .iter()
            .find(|r| r.id == root_id)
            .cloned()
    }

    /// Strictly resolve and validate a relative path inside a root.
    /// Rejects path traversal, null bytes, ADS streams, reserved device names,
    /// symlink escapes, blocked system/secret directories, and disallowed file types.
    pub fn resolve_path(
        &self,
        root_id: &str,
        rel_path: &str,
        expect_file: bool,
    ) -> Result<(RootInfo, PathBuf, String), String> {
        let root = self
            .get_root(root_id)
            .ok_or_else(|| "Unknown root".to_string())?;

        let clean_rel = sanitize_rel_path(rel_path)?;
        let mut candidate = root.canonical_path.clone();
        if !clean_rel.is_empty() {
            for seg in clean_rel.split('/') {
                if is_blocked_segment(seg) {
                    return Err("Access denied to protected system or hidden path".to_string());
                }
                candidate.push(seg);
            }
        }

        // Reject symlink components that could escape root
        let meta = fs::symlink_metadata(&candidate).map_err(|_| "Not found".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("Symlinks are blocked for security".to_string());
        }

        let canonical = fs::canonicalize(&candidate).map_err(|_| "Not found".to_string())?;
        if !canonical.starts_with(&root.canonical_path) {
            return Err("Path escapes allowed root".to_string());
        }

        if expect_file {
            if !canonical.is_file() {
                return Err("Not a file".to_string());
            }
            if !self.is_file_allowed(&canonical) {
                return Err("File type is restricted in read-only media mode".to_string());
            }
        } else if !canonical.is_dir() {
            return Err("Not a directory".to_string());
        }

        Ok((root, canonical, clean_rel))
    }

    pub fn is_file_allowed(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let lower_name = name.to_lowercase();
        if lower_name.starts_with('.') || BLOCKED_FILE_NAMES.contains(&lower_name.as_str()) {
            return false;
        }
        // Never serve private keys, env files, or executables even in --all-files mode
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "pem" | "key" | "p12" | "pfx" | "kdbx" | "env" | "exe" | "dll" | "sys" | "bat"
                | "cmd" | "ps1" | "msi" | "reg" | "lnk" | "sqlite" | "db"
        ) {
            return false;
        }

        let kind = classify_extension(&ext);
        match kind {
            MediaKind::Image | MediaKind::Video | MediaKind::Audio => true,
            MediaKind::Doc => self.include_docs || self.all_files,
            MediaKind::Other => self.all_files,
            MediaKind::Dir => false,
        }
    }

    /// List a directory (strictly read-only), returning sorted entries and counts.
    pub fn list_dir(
        &self,
        root_id: &str,
        rel_path: &str,
        sort_by: SortBy,
        order: SortOrder,
        folders_first: bool,
        kind_filter: Option<MediaKind>,
    ) -> Result<ListingResponse, String> {
        let (root, dir_path, clean_rel) = self.resolve_path(root_id, rel_path, false)?;
        let read_dir = fs::read_dir(&dir_path).map_err(|e| format!("Cannot read directory: {e}"))?;

        let mut entries = Vec::with_capacity(64);
        let mut counts = KindCounts::default();

        for item in read_dir.flatten() {
            let Ok(ft) = item.file_type() else { continue };
            // Never follow symlinks
            if ft.is_symlink() {
                continue;
            }
            let file_name_os = item.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if is_blocked_segment(name) {
                continue;
            }

            let is_dir = ft.is_dir();
            let full = item.path();

            if !is_dir && !self.is_file_allowed(&full) {
                continue;
            }

            let Ok(meta) = item.metadata() else {
                continue;
            };

            let ext = if is_dir {
                String::new()
            } else {
                full.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_lowercase())
                    .unwrap_or_default()
            };

            let kind = if is_dir {
                MediaKind::Dir
            } else {
                classify_extension(&ext)
            };

            match kind {
                MediaKind::Dir => counts.dirs += 1,
                MediaKind::Image => counts.images += 1,
                MediaKind::Video => counts.videos += 1,
                MediaKind::Audio => counts.audio += 1,
                MediaKind::Doc => counts.docs += 1,
                MediaKind::Other => counts.other += 1,
            }

            if let Some(filter) = kind_filter {
                if kind != filter {
                    continue;
                }
            }

            let child_rel = if clean_rel.is_empty() {
                name.to_string()
            } else {
                format!("{clean_rel}/{name}")
            };

            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let created = meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(modified);

            let mime = if is_dir {
                "inode/directory".to_string()
            } else {
                guess_media_mime(&ext, &full)
            };

            entries.push(MediaEntry {
                name: name.to_string(),
                rel_path: child_rel,
                root_id: root.id.clone(),
                kind,
                ext,
                mime,
                size: if is_dir { 0 } else { meta.len() },
                modified,
                created,
                is_dir,
            });
        }

        sort_entries(&mut entries, sort_by, order, folders_first);

        let breadcrumbs = build_breadcrumbs(&clean_rel);
        let total_entries = entries.len();

        Ok(ListingResponse {
            root_id: root.id,
            root_label: root.label,
            rel_path: clean_rel,
            breadcrumbs,
            entries,
            total_entries,
            counts,
        })
    }

    /// Ultra-fast folder peek for navigation-bar press preview (<5ms non-recursive scan).
    pub fn peek_folder(&self, root_id: &str, rel_path: &str) -> Result<FolderPeekResponse, String> {
        let (root, dir_path, clean_rel) = self.resolve_path(root_id, rel_path, false)?;
        let read_dir = fs::read_dir(&dir_path).map_err(|e| format!("Cannot read directory: {e}"))?;

        let mut counts = KindCounts::default();
        let mut total_size: u64 = 0;
        let mut sample_media = Vec::with_capacity(8);
        let mut subfolders = Vec::with_capacity(8);

        for item in read_dir.flatten() {
            let Ok(ft) = item.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let name_os = item.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if is_blocked_segment(name) {
                continue;
            }
            let full = item.path();
            if ft.is_dir() {
                counts.dirs += 1;
                if subfolders.len() < 8 {
                    subfolders.push(name.to_string());
                }
                continue;
            }
            if !self.is_file_allowed(&full) {
                continue;
            }
            let Ok(meta) = item.metadata() else { continue };
            let ext = full
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
                .unwrap_or_default();
            let kind = classify_extension(&ext);
            let sz = meta.len();
            total_size = total_size.saturating_add(sz);

            match kind {
                MediaKind::Image => counts.images += 1,
                MediaKind::Video => counts.videos += 1,
                MediaKind::Audio => counts.audio += 1,
                MediaKind::Doc => counts.docs += 1,
                MediaKind::Other => counts.other += 1,
                MediaKind::Dir => {}
            }

            if sample_media.len() < 6 && matches!(kind, MediaKind::Image | MediaKind::Video) {
                let child_rel = if clean_rel.is_empty() {
                    name.to_string()
                } else {
                    format!("{clean_rel}/{name}")
                };
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                sample_media.push(MediaEntry {
                    name: name.to_string(),
                    rel_path: child_rel,
                    root_id: root.id.clone(),
                    kind,
                    ext: ext.clone(),
                    mime: guess_media_mime(&ext, &full),
                    size: sz,
                    modified,
                    created: modified,
                    is_dir: false,
                });
            }
        }

        subfolders.sort_by(|a, b| compare_ignore_case(a, b));
        let display_name = if clean_rel.is_empty() {
            root.label.clone()
        } else {
            clean_rel
                .rsplit('/')
                .next()
                .unwrap_or(&root.label)
                .to_string()
        };

        Ok(FolderPeekResponse {
            root_id: root.id,
            rel_path: clean_rel,
            name: display_name,
            counts,
            total_size,
            sample_media,
            subfolders,
        })
    }

    /// Fast bounded recursive search across one root/subfolder or ALL roots/drives.
    pub fn search(
        &self,
        root_id: Option<&str>,
        rel_path: Option<&str>,
        query: &str,
        kind_filter: Option<MediaKind>,
        min_size: Option<u64>,
        max_size: Option<u64>,
        sort_by: SortBy,
        order: SortOrder,
        max_results: usize,
    ) -> Result<Vec<MediaEntry>, String> {
        let q_lower = query.trim().to_lowercase();
        let terms: Vec<&str> = q_lower.split_whitespace().collect();
        let cap = max_results.clamp(1, 500);
        let deadline = Instant::now() + std::time::Duration::from_secs(6);

        let search_targets: Vec<(RootInfo, PathBuf)> = if let Some(rid) = root_id {
            let (root, dir_path, _) = self.resolve_path(rid, rel_path.unwrap_or(""), false)?;
            vec![(root, dir_path)]
        } else {
            self.list_roots()
                .into_iter()
                .map(|r| {
                    let p = r.canonical_path.clone();
                    (r, p)
                })
                .collect()
        };

        let mut results = Vec::with_capacity(cap.min(128));
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();

        'outer: for (root, start_dir) in search_targets {
            let walker = WalkDir::new(&start_dir)
                .follow_links(false)
                .max_depth(12)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 {
                        return true;
                    }
                    if e.path_is_symlink() {
                        return false;
                    }
                    e.file_name()
                        .to_str()
                        .map(|n| !is_blocked_segment(n))
                        .unwrap_or(false)
                });

            let mut visited = 0usize;
            for entry in walker.flatten() {
                visited += 1;
                if visited % 256 == 0 && Instant::now() >= deadline {
                    break 'outer;
                }
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                let is_dir = entry.file_type().is_dir();
                if !is_dir && !self.is_file_allowed(path) {
                    continue;
                }

                let Some(name) = entry.file_name().to_str() else {
                    continue;
                };
                let name_lower = name.to_lowercase();
                if !terms.is_empty() && !terms.iter().all(|t| name_lower.contains(t)) {
                    continue;
                }

                let ext = if is_dir {
                    String::new()
                } else {
                    path.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_lowercase())
                        .unwrap_or_default()
                };
                let kind = if is_dir {
                    MediaKind::Dir
                } else {
                    classify_extension(&ext)
                };

                if let Some(kf) = kind_filter {
                    if kind != kf {
                        continue;
                    }
                }

                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let sz = if is_dir { 0 } else { meta.len() };
                if let Some(min_s) = min_size {
                    if is_dir || sz < min_s {
                        continue;
                    }
                }
                if let Some(max_s) = max_size {
                    if is_dir || sz > max_s {
                        continue;
                    }
                }

                // Deduplicate when searching across overlapping roots (e.g. Pictures + C:)
                if let Ok(canon) = fs::canonicalize(path) {
                    if !canon.starts_with(&root.canonical_path) {
                        continue;
                    }
                    if !seen_paths.insert(canon) {
                        continue;
                    }
                }

                let Ok(stripped) = path.strip_prefix(&root.canonical_path) else {
                    continue;
                };
                let rel = stripped
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(os) => os.to_str().map(|s| s.to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");

                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let created = meta
                    .created()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(modified);

                results.push(MediaEntry {
                    name: name.to_string(),
                    rel_path: rel,
                    root_id: root.id.clone(),
                    kind,
                    ext: ext.clone(),
                    mime: if is_dir {
                        "inode/directory".to_string()
                    } else {
                        guess_media_mime(&ext, path)
                    },
                    size: sz,
                    modified,
                    created,
                    is_dir,
                });

                if results.len() >= cap {
                    break 'outer;
                }
            }
        }

        sort_entries(&mut results, sort_by, order, true);
        Ok(results)
    }
}

pub fn sanitize_rel_path(input: &str) -> Result<String, String> {
    if input.contains('\0') {
        return Err("Invalid path: null byte".to_string());
    }
    let trimmed = input.trim_matches(|c| c == '/' || c == '\\');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Path traversal blocked".to_string());
        }
        if seg.contains(':') || seg.chars().any(|c| c.is_control()) {
            return Err("Invalid path segment".to_string());
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_lowercase();
        if RESERVED_WINDOWS_NAMES.contains(&stem.as_str()) {
            return Err("Reserved device name blocked".to_string());
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn is_blocked_segment(name: &str) -> bool {
    if name.starts_with('.') || name.starts_with('$') {
        return true;
    }
    let lower = name.to_lowercase();
    BLOCKED_DIR_NAMES.contains(&lower.as_str()) || BLOCKED_FILE_NAMES.contains(&lower.as_str())
}

pub fn classify_extension(ext: &str) -> MediaKind {
    match ext {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "avif" | "heic" | "heif" | "tiff"
        | "tif" | "ico" | "svg" => MediaKind::Image,
        "mp4" | "m4v" | "mov" | "webm" | "mkv" | "avi" | "mpeg" | "mpg" | "ogv" | "3gp" | "ts"
        | "m2ts" | "wmv" | "flv" => MediaKind::Video,
        "mp3" | "m4a" | "aac" | "wav" | "flac" | "ogg" | "opus" | "wma" | "aiff" | "alac" => {
            MediaKind::Audio
        }
        "pdf" => MediaKind::Doc,
        _ => MediaKind::Other,
    }
}

pub fn guess_media_mime(ext: &str, path: &Path) -> String {
    match ext {
        "mp4" | "m4v" => "video/mp4".to_string(),
        "mov" => "video/quicktime".to_string(),
        "webm" => "video/webm".to_string(),
        "mkv" => "video/x-matroska".to_string(),
        "avi" => "video/x-msvideo".to_string(),
        "mp3" => "audio/mpeg".to_string(),
        "m4a" => "audio/mp4".to_string(),
        "flac" => "audio/flac".to_string(),
        "wav" => "audio/wav".to_string(),
        "ogg" | "opus" => "audio/ogg".to_string(),
        "webp" => "image/webp".to_string(),
        "avif" => "image/avif".to_string(),
        "heic" => "image/heic".to_string(),
        "heif" => "image/heif".to_string(),
        "svg" => "image/svg+xml".to_string(),
        "pdf" => "application/pdf".to_string(),
        _ => mime_guess::from_path(path)
            .first_or_octet_stream()
            .essence_str()
            .to_string(),
    }
}

fn sort_entries(
    entries: &mut [MediaEntry],
    sort_by: SortBy,
    order: SortOrder,
    folders_first: bool,
) {
    if matches!(sort_by, SortBy::Random) {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        // Fisher-Yates shuffle (respecting folders_first if enabled)
        if folders_first {
            entries.sort_by_key(|e| !e.is_dir);
            let dir_count = entries.iter().take_while(|e| e.is_dir).count();
            for i in (1..dir_count).rev() {
                let j = rng.gen_range(0..=i);
                entries.swap(i, j);
            }
            let files = &mut entries[dir_count..];
            for i in (1..files.len()).rev() {
                let j = rng.gen_range(0..=i);
                files.swap(i, j);
            }
        } else {
            for i in (1..entries.len()).rev() {
                let j = rng.gen_range(0..=i);
                entries.swap(i, j);
            }
        }
        return;
    }

    entries.sort_by(|a, b| {
        if folders_first && a.is_dir != b.is_dir {
            return b.is_dir.cmp(&a.is_dir);
        }
        let ord = match sort_by {
            SortBy::Name => compare_ignore_case(&a.name, &b.name),
            SortBy::Size => a
                .size
                .cmp(&b.size)
                .then_with(|| compare_ignore_case(&a.name, &b.name)),
            SortBy::Modified => a
                .modified
                .cmp(&b.modified)
                .then_with(|| compare_ignore_case(&a.name, &b.name)),
            SortBy::Created => a
                .created
                .cmp(&b.created)
                .then_with(|| compare_ignore_case(&a.name, &b.name)),
            SortBy::Type => a
                .kind
                .sort_rank()
                .cmp(&b.kind.sort_rank())
                .then_with(|| a.ext.cmp(&b.ext))
                .then_with(|| compare_ignore_case(&a.name, &b.name)),
            SortBy::Random => std::cmp::Ordering::Equal,
        };
        match order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        }
    });
}

fn build_breadcrumbs(rel_path: &str) -> Vec<BreadcrumbItem> {
    if rel_path.is_empty() {
        return Vec::new();
    }
    let mut crumbs = Vec::new();
    let mut acc = String::new();
    for seg in rel_path.split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push(BreadcrumbItem {
            name: seg.to_string(),
            rel_path: acc.clone(),
        });
    }
    crumbs
}

fn discover_explicit_roots(paths: &[PathBuf]) -> Vec<RootInfo> {
    let mut out = Vec::new();
    for (idx, p) in paths.iter().enumerate() {
        if let Ok(canon) = fs::canonicalize(p) {
            if canon.is_dir() {
                let label = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| p.display().to_string());
                out.push(RootInfo {
                    id: format!("r{idx}"),
                    label,
                    kind: "folder".to_string(),
                    path: p.clone(),
                    canonical_path: canon,
                    total_bytes: None,
                    free_bytes: None,
                    is_removable: false,
                });
            }
        }
    }
    out
}

fn discover_auto_roots() -> Vec<RootInfo> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // 1. Quick shortcuts to standard user media folders
    let shortcuts: Vec<(&str, &str, Option<PathBuf>)> = vec![
        ("pictures", "Pictures", dirs::picture_dir()),
        ("videos", "Videos", dirs::video_dir()),
        ("music", "Music", dirs::audio_dir()),
        ("downloads", "Downloads", dirs::download_dir()),
    ];
    for (id, label, maybe_path) in shortcuts {
        if let Some(p) = maybe_path {
            if let Ok(canon) = fs::canonicalize(&p) {
                if canon.is_dir() && seen.insert(canon.clone()) {
                    out.push(RootInfo {
                        id: id.to_string(),
                        label: label.to_string(),
                        kind: "folder".to_string(),
                        path: p,
                        canonical_path: canon,
                        total_bytes: None,
                        free_bytes: None,
                        is_removable: false,
                    });
                }
            }
        }
    }

    // 2. Platform-specific drives & external drives
    #[cfg(windows)]
    {
        for d in discover_windows_drives() {
            if seen.insert(d.canonical_path.clone()) {
                out.push(d);
            }
        }
    }

    #[cfg(unix)]
    {
        for d in discover_unix_and_wsl_drives() {
            if seen.insert(d.canonical_path.clone()) {
                out.push(d);
            }
        }
    }

    out
}

#[cfg(windows)]
fn discover_windows_drives() -> Vec<RootInfo> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;

    let mut drives = Vec::new();
    let mask = unsafe { GetLogicalDrives() };

    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root_str = format!("{letter}:\\");
        let wide: Vec<u16> = OsStr::new(&root_str)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if !matches!(dtype, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_REMOTE | DRIVE_CDROM) {
            continue;
        }

        let path = PathBuf::from(&root_str);
        let Ok(canon) = fs::canonicalize(&path) else {
            continue;
        };

        let mut vol_buf = [0u16; 261];
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                vol_buf.as_mut_ptr(),
                vol_buf.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        let vol_name = if vol_ok != 0 {
            let end = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&vol_buf[..end]).trim().to_string()
        } else {
            String::new()
        };

        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let space_ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                std::ptr::null_mut(),
            )
        };

        let is_removable = dtype == DRIVE_REMOVABLE || dtype == DRIVE_CDROM;
        let default_kind_label = if dtype == DRIVE_REMOVABLE {
            "External Drive"
        } else if dtype == DRIVE_REMOTE {
            "Network Drive"
        } else if dtype == DRIVE_CDROM {
            "Optical Drive"
        } else {
            "Local Disk"
        };

        let label = if !vol_name.is_empty() {
            format!("{vol_name} ({letter}:)")
        } else {
            format!("{default_kind_label} ({letter}:)")
        };

        drives.push(RootInfo {
            id: format!("drive-{}", letter.to_ascii_lowercase()),
            label,
            kind: if is_removable {
                "external".to_string()
            } else {
                "drive".to_string()
            },
            path,
            canonical_path: canon,
            total_bytes: if space_ok != 0 { Some(total_bytes) } else { None },
            free_bytes: if space_ok != 0 { Some(free_avail) } else { None },
            is_removable,
        });
    }

    // Put external/secondary drives prominently after C: or sorted cleanly
    drives
}

#[cfg(unix)]
fn discover_unix_and_wsl_drives() -> Vec<RootInfo> {
    let mut out = Vec::new();
    let in_wsl = crate::tls::is_wsl();

    // Add user home directory
    if let Some(home) = dirs::home_dir() {
        if let Ok(canon) = fs::canonicalize(&home) {
            if canon.is_dir() {
                out.push(RootInfo {
                    id: "home".to_string(),
                    label: if in_wsl {
                        "WSL Home (~)".to_string()
                    } else {
                        "Home (~)".to_string()
                    },
                    kind: if in_wsl {
                        "wsl".to_string()
                    } else {
                        "folder".to_string()
                    },
                    path: home,
                    canonical_path: canon,
                    total_bytes: None,
                    free_bytes: None,
                    is_removable: false,
                });
            }
        }
    }

    // Scan /mnt/* (WSL Windows + external drives like /mnt/c, /mnt/d, /mnt/e, /mnt/f)
    if let Ok(rd) = fs::read_dir("/mnt") {
        let mut mounts: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                if matches!(name.as_str(), "wsl" | "wslg") || name.starts_with('.') {
                    return None;
                }
                let p = e.path();
                if p.is_dir() {
                    Some((name, p))
                } else {
                    None
                }
            })
            .collect();
        mounts.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, p) in mounts {
            if let Ok(canon) = fs::canonicalize(&p) {
                let is_drive_letter = name.len() == 1 && name.chars().all(|c| c.is_ascii_alphabetic());
                let is_external = is_drive_letter && !name.eq_ignore_ascii_case("c");
                let label = if is_drive_letter {
                    let upper = name.to_uppercase();
                    if upper == "C" {
                        "Windows Drive (C:)".to_string()
                    } else {
                        format!("Drive ({upper}:) [/mnt/{name}]")
                    }
                } else {
                    format!("Mount ({name})")
                };
                out.push(RootInfo {
                    id: format!("mnt-{}", name.to_lowercase()),
                    label,
                    kind: if is_external {
                        "external".to_string()
                    } else {
                        "drive".to_string()
                    },
                    path: p,
                    canonical_path: canon,
                    total_bytes: None,
                    free_bytes: None,
                    is_removable: is_external,
                });
            }
        }
    }

    // Also scan Linux external mounts under /media/<user>/* and /run/media/<user>/*
    for base in ["/media", "/run/media"] {
        if let Ok(users) = fs::read_dir(base) {
            for user_dir in users.flatten() {
                if let Ok(devs) = fs::read_dir(user_dir.path()) {
                    for dev in devs.flatten() {
                        let p = dev.path();
                        if p.is_dir() {
                            if let (Some(name), Ok(canon)) =
                                (dev.file_name().to_str(), fs::canonicalize(&p))
                            {
                                let slug: String = name
                                    .chars()
                                    .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
                                    .collect();
                                out.push(RootInfo {
                                    id: format!("ext-{slug}"),
                                    label: format!("External ({name})"),
                                    kind: "external".to_string(),
                                    path: p,
                                    canonical_path: canon,
                                    total_bytes: None,
                                    free_bytes: None,
                                    is_removable: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    out
}
