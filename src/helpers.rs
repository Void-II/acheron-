// helpers.rs — external helper binaries: pinned download, lifecycle, outbound tests.
//
// Honesty rules (SPEC.md): a helper is only reported present/running when the
// binary exists on disk / the pid is alive. Downloads are version-pinned.
// SHA-256 is verified whenever a checksum is configured (env
// ACH_SHA256_<NAME> or $ACH_HOME/etc/helper-checksums.conf, `name=<hex>` lines);
// set ACH_REQUIRE_CHECKSUM=1 to refuse downloads without a configured checksum.
// We do not invent checksums we have not verified against upstream.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::{Outbound, State};
use crate::util;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- registry

pub struct HelperDef {
    pub name: &'static str,
    pub version: &'static str,
    /// Binary file name inside bin/ (also the name searched on PATH).
    pub bin: &'static str,
    /// Download URL template; {arch} = amd64|arm64, {arch2} = 64|arm64-v8a.
    /// Empty = no known official static build; ACH_HELPER_URL_<NAME> required.
    pub url: &'static str,
    /// "tar.gz" | "zip" | "raw" | ""
    pub archive: &'static str,
    /// Path of the binary inside the archive, {version}/{arch} substituted.
    pub inner: &'static str,
    pub source: &'static str,
    /// Pinned SHA-256 of the raw download per arch ("" = none published
    /// / not verified by us). Env/config checksum overrides these.
    pub sha256_amd64: &'static str,
    pub sha256_arm64: &'static str,
}

pub const HELPERS: &[HelperDef] = &[
    HelperDef {
        name: "sing-box",
        // 1.13.8: AnyTLS inbound landed in 1.12 (1.11.15 rejects the
        // whole config with "unknown inbound type: anytls"); ShadowTLS
        // v3 + detour verified live against this pin 2026-12-29.
        version: "1.13.8",
        bin: "sing-box",
        url: "https://github.com/SagerNet/sing-box/releases/download/v{version}/sing-box-{version}-linux-{arch}.tar.gz",
        archive: "tar.gz",
        inner: "sing-box-{version}-linux-{arch}/sing-box",
        source: "https://github.com/SagerNet/sing-box",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        name: "xray",
        version: "25.3.6",
        bin: "xray",
        url: "https://github.com/XTLS/Xray-core/releases/download/v{version}/Xray-linux-{arch2}.zip",
        archive: "zip",
        inner: "xray",
        source: "https://github.com/XTLS/Xray-core",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        name: "cloudflared",
        // Latest stable 2026-12-17 (GitHub releases/latest); 2025.5.0
        // showed as unsupported in the Cloudflare dashboard.
        version: "2026.12.2",
        bin: "cloudflared",
        url: "https://github.com/cloudflare/cloudflared/releases/download/{version}/cloudflared-linux-{arch}",
        archive: "raw",
        inner: "",
        source: "https://github.com/cloudflare/cloudflared",
        // From the 2026.12.2 release notes checksum list.
        sha256_amd64: "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
        sha256_arm64: "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
    },
    HelperDef {
        // MTProto fake-TLS sidecar. Asset mtg-<ver>-linux-<arch>.tar.gz
        // (amd64/arm64); binary `mtg` inside (tree search fallback).
        // Upstream publishes no checksum file we can pin, so downloads
        // warn by name unless ACH_SHA256_MTG / helper-checksums.conf set.
        name: "mtg",
        version: "2.3.0",
        bin: "mtg",
        url: "https://github.com/9seconds/mtg/releases/download/v{version}/mtg-{version}-linux-{arch}.tar.gz",
        archive: "tar.gz",
        inner: "mtg-{version}-linux-{arch}/mtg",
        source: "https://github.com/9seconds/mtg",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        // artem-russkikh/wireproxy-awg pinned release (same pin Grandgetta
        // ships); tarball contains `wireproxy`, installed as wireproxy-awg.
        // SHA-256 from the release checksums.txt.
        name: "wireproxy-awg",
        version: "v1.0.18",
        bin: "wireproxy-awg",
        url: "https://github.com/artem-russkikh/wireproxy-awg/releases/download/{version}/wireproxy_linux_{arch}.tar.gz",
        archive: "tar.gz",
        inner: "wireproxy",
        source: "https://github.com/artem-russkikh/wireproxy-awg",
        sha256_amd64: "6b9c6d10308cfe8b593b694473ae1feba9f6d91e81db01ea4f9f6a03ec673084",
        sha256_arm64: "ee05ae8426b78947832c95c39596d5e778f4d485e8208683264c08064f82e7a3",
    },
    HelperDef {
        // No official static OpenVPN binary is published. Use a system
        // openvpn (PATH) or ACH_HELPER_URL_OPENVPN pointing at your build.
        name: "openvpn",
        version: "system",
        bin: "openvpn",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://openvpn.net/community-downloads/",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        // Tor Project publishes expert bundles, not a stable single-binary
        // URL. Use system tor (PATH) or ACH_HELPER_URL_TOR.
        name: "tor",
        version: "system",
        bin: "tor",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://www.torproject.org/download/tor/",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        // Psiphon tunnel core pinned to an exact commit of
        // Psiphon-Labs/psiphon-tunnel-core-binaries (same pin Grandgetta
        // ships, proven on Altare). Upstream publishes linux x86_64 only;
        // arm64 gets a named error, not a wrong-arch binary.
        name: "psiphon",
        version: "5ef8dc79",
        bin: "psiphon-tunnel-core",
        url: "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/5ef8dc79dc7cb19b0db998bbe6c595e856f49439/linux/psiphon-tunnel-core-x86_64",
        archive: "raw",
        inner: "",
        source: "https://github.com/Psiphon-Labs/psiphon-tunnel-core-binaries",
        sha256_amd64: "1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb",
        sha256_arm64: "",
    },
    HelperDef {
        name: "dnstt-server",
        version: "unpinned",
        bin: "dnstt-server",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://www.bamsoftware.com/software/dnstt/ (build: go build ./dnstt-server)",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        name: "slipstream-server",
        version: "unpinned",
        bin: "slipstream-server",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://github.com/EndPositive/slipstream-rust",
        sha256_amd64: "",
        sha256_arm64: "",
    },
    HelperDef {
        name: "vaydns",
        version: "unpinned",
        bin: "vaydns-server",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://github.com/net2share/vaydns (vaydns-server)",
        sha256_amd64: "",
        sha256_arm64: "",
    },
];

pub fn helper_def(name: &str) -> Option<&'static HelperDef> {
    HELPERS.iter().find(|h| h.name == name || h.bin == name)
}

fn arch() -> (&'static str, &'static str) {
    match std::env::consts::ARCH {
        "aarch64" => ("arm64", "arm64-v8a"),
        _ => ("amd64", "64"),
    }
}

fn env_key(name: &str) -> String {
    name.to_uppercase().replace('-', "_")
}

pub fn bin_dir() -> PathBuf {
    util::home_dir().join("bin")
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(p) {
            return m.is_file() && (m.permissions().mode() & 0o111) != 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

/// Locate an already-present helper: $ACH_HOME/bin first, then PATH.
pub fn find_helper(name: &str) -> Option<PathBuf> {
    let def = helper_def(name)?;
    let local = bin_dir().join(def.bin);
    if is_executable(&local) {
        return Some(local);
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if dir.is_empty() {
                continue;
            }
            let cand = Path::new(dir).join(def.bin);
            if is_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn configured_sha256(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(format!("ACH_SHA256_{}", env_key(name))) {
        let v = v.trim().to_lowercase();
        if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(v);
        }
    }
    let conf = util::home_dir().join("etc").join("helper-checksums.conf");
    if let Ok(text) = fs::read_to_string(&conf) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == name {
                    let v = v.trim().to_lowercase();
                    if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn download_url(def: &HelperDef) -> Result<String, String> {
    if let Ok(u) = std::env::var(format!("ACH_HELPER_URL_{}", env_key(def.name))) {
        if !u.trim().is_empty() {
            return Ok(u.trim().to_string());
        }
    }
    if def.url.is_empty() {
        return Err(format!(
            "no pinned download URL for {} ({}). Install it on PATH, drop the binary at {}, \
             or set ACH_HELPER_URL_{} to a direct download URL. Source: {}",
            def.name,
            def.version,
            bin_dir().join(def.bin).display(),
            env_key(def.name),
            def.source
        ));
    }
    let (a, a2) = arch();
    if def.name == "psiphon" && a != "amd64" {
        return Err(
            "psiphon: upstream publishes linux x86_64 only, no arm64 ConsoleClient; \
             drop a binary at bin/psiphon-tunnel-core or set ACH_HELPER_URL_PSIPHON"
                .to_string(),
        );
    }
    Ok(def
        .url
        .replace("{version}", def.version)
        .replace("{arch2}", a2)
        .replace("{arch}", a))
}

/// First dotted version in a string as a comparable tuple
/// ("cloudflared version 2025.5.0 (built ...)" -> (2025,5,0,0)).
pub fn parse_version_tuple(text: &str) -> Option<(i64, i64, i64, i64)> {
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = token.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())) {
            let mut v = [0i64; 4];
            for (i, part) in parts.iter().take(4).enumerate() {
                v[i] = part.parse().unwrap_or(0);
            }
            return Some((v[0], v[1], v[2], v[3]));
        }
    }
    None
}

/// Installed version string of a helper binary, if it answers --version.
pub fn binary_version(name: &str, path: &Path) -> Option<String> {
    // Only probe helpers whose version flag is known to exit; an
    // unknown helper might treat --version as "start serving".
    if !matches!(name, "cloudflared" | "sing-box" | "xray" | "mtg") {
        return None;
    }
    let args: &[&str] = match name {
        "sing-box" | "xray" => &["version"],
        _ => &["--version"],
    };
    let out = Command::new(path).args(args).output().ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let tuple = parse_version_tuple(&text)?;
    Some(format!("{}.{}.{}", tuple.0, tuple.1, tuple.2))
}

fn append_service_log(key: &str, line: &str) {
    let dir = util::home_dir().join("logs");
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{}.log", key)))
    {
        use std::io::Write;
        let _ = writeln!(f, "acheron: {}", line);
    }
    eprintln!("acheron: {}", line);
}

/// Managed cloudflared older than the pin must be re-downloaded: the
/// dashboard drops support for old builds, and a present-but-ancient
/// binary otherwise never upgrades. Returns the installed version
/// when an upgrade is due. A custom ACH_HELPER_URL_CLOUDFLARED is the
/// admin's own pin and is left alone; a PATH binary is not ours to
/// replace (only the managed $ACH_HOME/bin copy is upgraded).
fn cloudflared_upgrade_due(def: &HelperDef, managed: &Path) -> Option<String> {
    if def.name != "cloudflared" {
        return None;
    }
    if std::env::var("ACH_HELPER_URL_CLOUDFLARED")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return None;
    }
    let current = binary_version(def.name, managed)?;
    let cur = parse_version_tuple(&current)?;
    let pin = parse_version_tuple(def.version)?;
    if cur < pin {
        Some(current)
    } else {
        None
    }
}

/// Ensure a helper binary exists, downloading the pinned build if needed
/// (and re-downloading a managed cloudflared older than the pin).
/// Returns the binary path. Errors are explicit (offline, no URL, checksum
/// mismatch, missing extractor) — never a fake success. A failed
/// cloudflared upgrade keeps the working old binary and logs by name.
pub fn ensure_helper(name: &str) -> Result<PathBuf, String> {
    let def = helper_def(name).ok_or_else(|| format!("unknown helper: {}", name))?;
    let managed = bin_dir().join(def.bin);
    if is_executable(&managed) {
        if let Some(current) = cloudflared_upgrade_due(def, &managed) {
            append_service_log(
                "cloudflared",
                &format!(
                    "cloudflared {} is older than pinned {}; re-downloading",
                    current, def.version
                ),
            );
            match download_and_install(def) {
                Ok(p) => {
                    append_service_log(
                        "cloudflared",
                        &format!("cloudflared upgraded {} -> {}", current, def.version),
                    );
                    return Ok(p);
                }
                Err(e) => {
                    append_service_log(
                        "cloudflared",
                        &format!(
                            "cloudflared upgrade {} -> {} failed, keeping {}: {}",
                            current, def.version, current, e
                        ),
                    );
                    return Ok(managed);
                }
            }
        }
        return Ok(managed);
    }
    if let Some(p) = find_helper(name) {
        return Ok(p);
    }
    download_and_install(def)
}

fn download_and_install(def: &HelperDef) -> Result<PathBuf, String> {
    let url = download_url(def)?;
    // Configured checksum wins; else the pinned per-arch checksum
    // (not applied to a custom ACH_HELPER_URL_* download).
    let custom_url = std::env::var(format!("ACH_HELPER_URL_{}", env_key(def.name)))
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let pinned_sha = if custom_url {
        ""
    } else if arch().0 == "arm64" {
        def.sha256_arm64
    } else {
        def.sha256_amd64
    };
    let want_sha = configured_sha256(def.name).or_else(|| {
        if pinned_sha.len() == 64 {
            Some(pinned_sha.to_string())
        } else {
            None
        }
    });
    if want_sha.is_none() && std::env::var("ACH_REQUIRE_CHECKSUM").as_deref() == Ok("1") {
        return Err(format!(
            "ACH_REQUIRE_CHECKSUM=1 but no checksum configured for {}; set ACH_SHA256_{} \
             or add `{}=<sha256>` to etc/helper-checksums.conf",
            def.name,
            env_key(def.name),
            def.name
        ));
    }
    if want_sha.is_none() {
        eprintln!(
            "acheron: warning: no published/configured sha256 for helper {} {};              download is NOT checksum-verified (set ACH_SHA256_{} to pin one)",
            def.name,
            def.version,
            env_key(def.name)
        );
    }
    let _ = util::ensure_dirs();
    let dir = bin_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    let tmp = dir.join(format!(".{}.download", def.bin));
    let _ = fs::remove_file(&tmp);

    let out = Command::new("curl")
        .args([
            "-fL",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(&tmp)
        .arg(&url)
        .output()
        .map_err(|e| format!("cannot run curl (needed to download {}): {}", def.name, e))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "download of {} {} failed (curl exit {}): {} — URL: {}",
            def.name,
            def.version,
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim(),
            url
        ));
    }

    if let Some(want) = &want_sha {
        let bytes = fs::read(&tmp).map_err(|e| format!("read download: {}", e))?;
        let got = util::sha256_hex(&bytes);
        if &got != want {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "sha256 mismatch for {}: configured {}, downloaded {} — refusing to install",
                def.name, want, got
            ));
        }
    }

    let dest = dir.join(def.bin);
    let archive = if std::env::var(format!("ACH_HELPER_URL_{}", env_key(def.name))).is_ok()
        && (url.ends_with(".tar.gz") || url.ends_with(".tgz"))
    {
        "tar.gz"
    } else if url.ends_with(".zip") {
        "zip"
    } else {
        def.archive
    };

    match archive {
        "raw" | "" => {
            fs::rename(&tmp, &dest)
                .or_else(|_| fs::copy(&tmp, &dest).map(|_| ()))
                .map_err(|e| format!("install {}: {}", dest.display(), e))?;
            let _ = fs::remove_file(&tmp);
        }
        "tar.gz" | "zip" => {
            let stage = dir.join(format!(".{}-extract", def.bin));
            let _ = fs::remove_dir_all(&stage);
            fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
            // Built-in extraction first: bare sandboxes have no unzip
            // (live failure 2026-12-29: wsfront dead, xray zip stranded).
            // python3 zipfile/tarfile is the fallback, then tar/unzip.
            if let Err(e) = extract_archive(&tmp, archive, &stage) {
                let _ = fs::remove_dir_all(&stage);
                let _ = fs::create_dir_all(&stage);
                if let Err(e2) = extract_via_python(&tmp, archive, &stage) {
                    let _ = fs::remove_dir_all(&stage);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!(
                        "extracting {} failed (built-in: {}; python3 fallback: {})",
                        def.name, e, e2
                    ));
                }
            }
            let (a, _) = arch();
            let inner = def
                .inner
                .replace("{version}", def.version)
                .replace("{arch}", a);
            let mut src = stage.join(&inner);
            if !src.is_file() {
                // Fall back to searching the extracted tree for the binary name.
                src = find_in_tree(&stage, def.bin).ok_or_else(|| {
                    format!(
                        "{} archive did not contain {} (looked for {})",
                        def.name, def.bin, inner
                    )
                })?;
            }
            fs::copy(&src, &dest).map_err(|e| format!("install {}: {}", dest.display(), e))?;
            let _ = fs::remove_dir_all(&stage);
            let _ = fs::remove_file(&tmp);
        }
        other => return Err(format!("unsupported archive kind: {}", other)),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
    }
    if !is_executable(&dest) {
        return Err(format!("{} installed at {} but is not executable", def.name, dest.display()));
    }
    Ok(dest)
}

// ------------------------------------------------- built-in extraction
//
// std-only zip (stored+deflate) and tar.gz extraction so helper
// downloads work on bare sandboxes without unzip/tar. DEFLATE is
// RFC 1951; zip reads the central directory; tar reads ustar blocks.

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}
impl<'a> BitReader<'a> {
    fn bits(&mut self, n: u32) -> Result<u32, String> {
        let mut v = 0u32;
        for i in 0..n {
            if self.pos >= self.data.len() {
                return Err("deflate: unexpected end".into());
            }
            let b = (self.data[self.pos] >> self.bit) & 1;
            v |= (b as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.pos += 1;
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Huffman {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut offs = [0u16; 16];
        for i in 1..16 {
            offs[i] = offs[i - 1] + counts[i - 1];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l > 0).count()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Huffman { counts, symbols }
    }
    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("deflate: bad huffman code".into())
    }
}

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

pub fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut br = BitReader { data, pos: 0, bit: 0 };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                if br.pos + 4 > data.len() {
                    return Err("deflate: stored block truncated".into());
                }
                let len = u16::from_le_bytes([data[br.pos], data[br.pos + 1]]) as usize;
                br.pos += 4;
                if br.pos + len > data.len() {
                    return Err("deflate: stored block overrun".into());
                }
                out.extend_from_slice(&data[br.pos..br.pos + len]);
                br.pos += len;
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    let mut l = [8u8; 288];
                    for x in l.iter_mut().take(144).skip(0) { *x = 8; }
                    for x in l.iter_mut().take(256).skip(144) { *x = 9; }
                    for x in l.iter_mut().take(280).skip(256) { *x = 7; }
                    for x in l.iter_mut().skip(280) { *x = 8; }
                    (Huffman::new(&l), Huffman::new(&[5u8; 30]))
                } else {
                    let hlit = br.bits(5)? as usize + 257;
                    let hdist = br.bits(5)? as usize + 1;
                    let hclen = br.bits(4)? as usize + 4;
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let mut clen = [0u8; 19];
                    for i in 0..hclen {
                        clen[ORDER[i]] = br.bits(3)? as u8;
                    }
                    let ch = Huffman::new(&clen);
                    let mut lengths = vec![0u8; hlit + hdist];
                    let mut i = 0;
                    while i < lengths.len() {
                        let sym = ch.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                lengths[i] = sym as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err("deflate: repeat with no previous".into());
                                }
                                let prev = lengths[i - 1];
                                let rep = 3 + br.bits(2)? as usize;
                                for _ in 0..rep {
                                    if i >= lengths.len() { return Err("deflate: length overrun".into()); }
                                    lengths[i] = prev;
                                    i += 1;
                                }
                            }
                            17 => {
                                let rep = 3 + br.bits(3)? as usize;
                                i += rep;
                            }
                            18 => {
                                let rep = 11 + br.bits(7)? as usize;
                                i += rep;
                            }
                            _ => return Err("deflate: bad length symbol".into()),
                        }
                    }
                    if i > lengths.len() {
                        return Err("deflate: length overrun".into());
                    }
                    (
                        Huffman::new(&lengths[..hlit]),
                        Huffman::new(&lengths[hlit..]),
                    )
                };
                loop {
                    let sym = lit.decode(&mut br)?;
                    match sym {
                        0..=255 => out.push(sym as u8),
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            if idx >= 29 {
                                return Err("deflate: bad length code".into());
                            }
                            let len = LEN_BASE[idx] + br.bits(LEN_EXTRA[idx])? as usize;
                            let dsym = dist.decode(&mut br)? as usize;
                            if dsym >= 30 {
                                return Err("deflate: bad distance code".into());
                            }
                            let d = DIST_BASE[dsym] + br.bits(DIST_EXTRA[dsym])? as usize;
                            if d > out.len() {
                                return Err("deflate: distance too far".into());
                            }
                            let start = out.len() - d;
                            for k in 0..len {
                                let byte = out[start + k];
                                out.push(byte);
                            }
                        }
                        _ => return Err("deflate: bad literal/length".into()),
                    }
                }
            }
            _ => return Err("deflate: reserved block type".into()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("not gzip".into());
    }
    let flg = data[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > data.len() { return Err("gzip truncated".into()); }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    for flag in [0x08u8, 0x10] {
        if flg & flag != 0 {
            while pos < data.len() && data[pos] != 0 { pos += 1; }
            pos += 1;
        }
    }
    if flg & 0x02 != 0 {
        pos += 2;
    }
    if pos >= data.len() {
        return Err("gzip truncated".into());
    }
    inflate(&data[pos..])
}

fn safe_join(stage: &Path, name: &str) -> Option<PathBuf> {
    let mut p = stage.to_path_buf();
    for part in name.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        p.push(part);
    }
    Some(p)
}

fn extract_zip(data: &[u8], stage: &Path) -> Result<(), String> {
    // End of central directory: scan last 64k for PK\x05\x06.
    let start = data.len().saturating_sub(65557);
    let mut eocd = None;
    for i in (start..data.len().saturating_sub(21)).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or("zip: no end-of-central-directory")?;
    let rd16 = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]) as usize;
    let rd32 = |o: usize| {
        u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as usize
    };
    let count = rd16(eocd + 10);
    let mut pos = rd32(eocd + 16);
    let mut extracted = 0usize;
    for _ in 0..count {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err("zip: bad central directory".into());
        }
        let method = rd16(pos + 10);
        let comp_size = rd32(pos + 20);
        let name_len = rd16(pos + 28);
        let extra_len = rd16(pos + 30);
        let comment_len = rd16(pos + 32);
        let local_off = rd32(pos + 42);
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        if local_off + 30 > data.len() || &data[local_off..local_off + 4] != b"PK\x03\x04" {
            return Err("zip: bad local header".into());
        }
        let lname = rd16(local_off + 26);
        let lextra = rd16(local_off + 28);
        let data_start = local_off + 30 + lname + lextra;
        if data_start + comp_size > data.len() {
            return Err("zip: entry overrun".into());
        }
        let comp = &data[data_start..data_start + comp_size];
        let bytes = match method {
            0 => comp.to_vec(),
            8 => inflate(comp)?,
            m => return Err(format!("zip: unsupported method {}", m)),
        };
        let dest = safe_join(stage, &name).ok_or("zip: unsafe path")?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
        extracted += 1;
    }
    if extracted == 0 {
        return Err("zip: no files".into());
    }
    Ok(())
}

fn extract_tar(data: &[u8], stage: &Path) -> Result<(), String> {
    let mut pos = 0usize;
    let mut extracted = 0usize;
    while pos + 512 <= data.len() {
        let block = &data[pos..pos + 512];
        if block.iter().all(|&x| x == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&block[0..100])
            .trim_end_matches('\0')
            .to_string();
        let prefix = String::from_utf8_lossy(&block[345..500])
            .trim_end_matches('\0')
            .to_string();
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        let size_str = String::from_utf8_lossy(&block[124..136]).to_string();
        let size = usize::from_str_radix(size_str.trim().trim_end_matches('\0').trim(), 8)
            .unwrap_or(0);
        let typeflag = block[156];
        pos += 512;
        if pos + size > data.len() {
            return Err("tar: entry overrun".into());
        }
        if typeflag == b'0' || typeflag == 0 {
            if let Some(dest) = safe_join(stage, &full) {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&dest, &data[pos..pos + size]).map_err(|e| e.to_string())?;
                extracted += 1;
            }
        }
        pos += (size + 511) / 512 * 512;
    }
    if extracted == 0 {
        return Err("tar: no files".into());
    }
    Ok(())
}

pub fn extract_archive(archive_path: &Path, kind: &str, stage: &Path) -> Result<(), String> {
    let data = fs::read(archive_path).map_err(|e| e.to_string())?;
    match kind {
        "zip" => extract_zip(&data, stage),
        "tar.gz" => extract_tar(&gunzip(&data)?, stage),
        other => Err(format!("unsupported archive kind: {}", other)),
    }
}

fn extract_via_python(archive_path: &Path, kind: &str, stage: &Path) -> Result<(), String> {
    let script = if kind == "zip" {
        "import zipfile,sys;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])"
    } else {
        "import tarfile,sys;tarfile.open(sys.argv[1]).extractall(sys.argv[2])"
    };
    let out = Command::new("python3")
        .args(["-c", script])
        .arg(archive_path)
        .arg(stage)
        .output()
        .map_err(|e| format!("cannot run python3: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn find_in_tree(dir: &Path, name: &str) -> Option<PathBuf> {
    let rd = fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(found) = find_in_tree(&p, name) {
                return Some(found);
            }
        } else if p.file_name().map(|f| f == name).unwrap_or(false) {
            return Some(p);
        }
    }
    None
}

pub fn helper_status() -> J {
    let mut items = Vec::new();
    for def in HELPERS {
        let found = find_helper(def.name);
        let url = download_url(def).unwrap_or_default();
        items.push(obj(vec![
            ("name", s(def.name)),
            ("version", s(def.version)),
            ("bin", s(def.bin)),
            ("present", b(found.is_some())),
            (
                "path",
                s(found.as_ref().map(|p| p.display().to_string()).unwrap_or_default().as_str()),
            ),
            ("download_url", s(&url)),
            (
                "installed_version",
                s(found
                    .as_ref()
                    .and_then(|p| binary_version(def.name, p))
                    .unwrap_or_default()
                    .as_str()),
            ),
            (
                "upgrade_available",
                b(found
                    .as_ref()
                    .map(|p| {
                        p == &bin_dir().join(def.bin)
                            && cloudflared_upgrade_due(def, p).is_some()
                    })
                    .unwrap_or(false)),
            ),
            ("checksum_configured", b(configured_sha256(def.name).is_some())),
            ("source", s(def.source)),
        ]));
    }
    obj(vec![("ok", b(true)), ("helpers", arr(items))])
}

// ------------------------------------------------------- instance lifecycle

/// Deterministic local SOCKS port for a helper-backed outbound. Must match
/// singbox.rs routing. Per-instance: tor 9050+n, psiphon 18081+n
/// (n = index among same-kind outbounds; first instance keeps the legacy
/// tor port), awg 19100+idx, openvpn 19200+idx, xray 19300+idx
/// (idx = index in state.outbounds). extra.socks_port overrides any kind.
/// Before 0.2.5 every tor shared 9050 and every psiphon 19081, so
/// multi-instance countries collided on one process/port.
pub fn socks_port(state: &State, outbound: &Outbound) -> Option<i64> {
    if !is_helper_kind(&outbound.kind) {
        return None;
    }
    let override_port = outbound.extra.get_i64("socks_port");
    if override_port > 0 && override_port <= 65535 {
        return Some(override_port);
    }
    let idx = state
        .outbounds
        .iter()
        .position(|o| o.id == outbound.id)
        .unwrap_or(0) as i64;
    let kind_idx = state
        .outbounds
        .iter()
        .filter(|o| o.kind == outbound.kind)
        .position(|o| o.id == outbound.id)
        .unwrap_or(0) as i64;
    match outbound.kind.as_str() {
        "tor" => Some(9050 + kind_idx),
        "psiphon" => Some(18081 + kind_idx),
        "awg" => Some(19100 + idx),
        "openvpn" => Some(19200 + idx),
        "xray" => Some(19300 + idx),
        _ => None,
    }
}

/// Helper outbounds that must be running: enabled, attached to an active
/// user or an enabled inbound (attached list or selected). These
/// auto-start on sync/serve and never idle-sleep — a client variant
/// connect cannot wake a dead helper by itself (live failure 2026-12-29).
pub fn attached_helper_outbounds(state: &State) -> Vec<Outbound> {
    let mut ids: Vec<String> = Vec::new();
    let push = |id: &str, ids: &mut Vec<String>| {
        if !id.is_empty() && !ids.iter().any(|x| x == id) {
            ids.push(id.to_string());
        }
    };
    for u in state.users.iter().filter(|u| u.active()) {
        for id in &u.outbounds {
            push(id, &mut ids);
        }
        push(&u.selected_outbound.clone(), &mut ids);
    }
    for i in state.inbounds.iter().filter(|i| i.enabled) {
        for id in &i.outbounds {
            push(id, &mut ids);
        }
        push(&i.selected_outbound.clone(), &mut ids);
    }
    state
        .outbounds
        .iter()
        .filter(|o| o.enabled && is_helper_kind(&o.kind) && ids.contains(&o.id))
        .cloned()
        .collect()
}

pub fn is_attached_helper(state: &State, outbound: &Outbound) -> bool {
    attached_helper_outbounds(state)
        .iter()
        .any(|o| o.id == outbound.id)
}

/// Start every attached helper; failures named per outbound, ok=false
/// if any attached helper failed (never masked).
pub fn sync_helpers(state: &State) -> J {
    let mut results = Vec::new();
    let mut ok = true;
    for ob in attached_helper_outbounds(state) {
        let r = start_helper(state, &ob);
        if !r.get_bool("ok") {
            ok = false;
        }
        results.push(r);
    }
    obj(vec![
        ("ok", b(ok)),
        ("attached", arr(results)),
    ])
}

pub fn is_helper_kind(kind: &str) -> bool {
    matches!(kind, "tor" | "psiphon" | "awg" | "openvpn" | "xray")
}

fn helper_name_for(kind: &str) -> Option<&'static str> {
    match kind {
        "tor" => Some("tor"),
        "psiphon" => Some("psiphon"),
        "awg" => Some("wireproxy-awg"),
        "openvpn" => Some("openvpn"),
        "xray" => Some("xray"),
        _ => None,
    }
}

pub fn instance_key(outbound: &Outbound) -> String {
    format!("helper-{}", util::slug(&outbound.id))
}

fn run_dir() -> PathBuf {
    util::home_dir().join("run")
}
fn log_dir() -> PathBuf {
    util::home_dir().join("logs")
}

pub fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    // Zombie children of the long-lived serve process stay in /proc
    // forever (nobody wait()s them); state Z is dead, not running —
    // otherwise the watchdog sees a crashed core as healthy.
    if let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", pid)) {
        if let Some(rest) = stat.rsplit(')').next() {
            let state = rest.trim_start().chars().next().unwrap_or('?');
            return state != 'Z' && state != 'X';
        }
        return true;
    }
    if Path::new(&format!("/proc/{}", pid)).exists() {
        return true;
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|st| st.success())
        .unwrap_or(false)
}

pub fn read_pid(key: &str) -> Option<i64> {
    let p = run_dir().join(format!("{}.pid", key));
    fs::read_to_string(p).ok()?.trim().parse::<i64>().ok()
}

pub fn is_running(key: &str) -> bool {
    read_pid(key).map(pid_alive).unwrap_or(false)
}

pub fn port_listening(port: i64) -> bool {
    if port <= 0 || port > 65535 {
        return false;
    }
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port as u16)),
        Duration::from_millis(400),
    )
    .is_ok()
}

/// Spawn a detached process (survives this CLI invocation), stdout+stderr
/// appended to logs/<key>.log, pid written to run/<key>.pid.
pub fn spawn_detached(key: &str, program: &Path, args: &[String], envs: &[(&str, &str)]) -> Result<i64, String> {
    let _ = util::ensure_dirs();
    let _ = fs::create_dir_all(run_dir());
    let _ = fs::create_dir_all(log_dir());
    if let Some(pid) = read_pid(key) {
        if pid_alive(pid) {
            return Ok(pid);
        }
    }
    let log_path = log_dir().join(format!("{}.log", key));
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open log {}: {}", log_path.display(), e))?;
    let log_err = log.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // Detach from our process group where setsid exists, so terminal close /
    // panel restart does not take helpers down with it.
    // Absolute setsid path: a bare PATH (sandbox install sim) must
    // not turn every spawn into ENOENT.
    let setsid = ["/usr/bin/setsid", "/bin/setsid"]
        .iter()
        .find(|p| Path::new(p).exists());
    let child = if let Some(setsid) = setsid {
        let mut c = Command::new(setsid);
        c.arg(program).args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                fs::OpenOptions::new().create(true).append(true).open(&log_path).map_err(|e| e.to_string())?,
            ))
            .stderr(Stdio::from(
                fs::OpenOptions::new().create(true).append(true).open(&log_path).map_err(|e| e.to_string())?,
            ));
        for (k, v) in envs {
            c.env(k, v);
        }
        c.spawn()
    } else {
        cmd.spawn()
    }
    .map_err(|e| format!("spawn {}: {}", program.display(), e))?;
    let pid = child.id() as i64;
    // Dropping Child does not kill the process; we track it via the pidfile.
    drop(child);
    let pid_path = run_dir().join(format!("{}.pid", key));
    fs::write(&pid_path, format!("{}\n", pid))
        .map_err(|e| format!("write pidfile {}: {}", pid_path.display(), e))?;
    // Give it a moment; a helper that dies instantly is an error, not success.
    std::thread::sleep(Duration::from_millis(400));
    if !pid_alive(pid) {
        let _ = fs::remove_file(&pid_path);
        return Err(format!(
            "{} exited immediately; last log lines:\n{}",
            key,
            tail_file(&log_path, 15)
        ));
    }
    Ok(pid)
}

pub fn stop_key(key: &str) -> Result<J, String> {
    let pid = read_pid(key);
    let pid_path = run_dir().join(format!("{}.pid", key));
    match pid {
        Some(pid) if pid_alive(pid) => {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            let deadline = Instant::now() + Duration::from_secs(5);
            while pid_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            if pid_alive(pid) {
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
                std::thread::sleep(Duration::from_millis(200));
            }
            let _ = fs::remove_file(&pid_path);
            Ok(obj(vec![
                ("ok", b(!pid_alive(pid))),
                ("key", s(key)),
                ("pid", n(pid)),
                ("stopped", b(!pid_alive(pid))),
            ]))
        }
        _ => {
            let _ = fs::remove_file(&pid_path);
            Ok(obj(vec![
                ("ok", b(true)),
                ("key", s(key)),
                ("pid", n(0)),
                ("stopped", b(false)),
                ("note", s("was not running")),
            ]))
        }
    }
}

pub fn tail_file(path: &Path, lines: usize) -> String {
    match fs::read_to_string(path) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            let start = all.len().saturating_sub(lines);
            all[start..].join("\n")
        }
        Err(_) => String::new(),
    }
}

// ------------------------------------------------------------- idle sleep

pub fn touch_last_used(outbound: &Outbound) {
    let _ = fs::create_dir_all(run_dir());
    let p = run_dir().join(format!("{}.last_used", instance_key(outbound)));
    let _ = fs::write(p, format!("{}\n", util::now_unix()));
}

pub fn last_used(outbound: &Outbound) -> i64 {
    let p = run_dir().join(format!("{}.last_used", instance_key(outbound)));
    fs::read_to_string(p)
        .ok()
        .and_then(|t| t.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

fn idle_limit_secs(kind: &str) -> Option<i64> {
    match kind {
        "psiphon" => Some(10 * 60),
        "tor" => Some(30 * 60),
        _ => None,
    }
}

/// Stop tor/psiphon helpers idle past their limit. There is no background
/// daemon in the CLI itself: `acheron serve` (or a cron calling
/// `acheron api services` / this check) must invoke it periodically, and
/// start_helper/wake brings a slept helper back on demand. last_used is
/// touched by start_helper and by test_outbound; the panel should also touch
/// it when a user actually routes through the outbound.
pub fn check_idle(state: &State) -> J {
    let now = util::now_unix();
    let mut slept = Vec::new();
    let mut kept = Vec::new();
    for ob in &state.outbounds {
        // Attached helpers stay running: client traffic cannot wake
        // them, so idle-sleeping one breaks its variant configs.
        if is_attached_helper(state, ob) {
            if is_running(&instance_key(ob)) {
                kept.push(s(&ob.id));
            }
            continue;
        }
        let limit = match idle_limit_secs(&ob.kind) {
            Some(l) => l,
            None => continue,
        };
        let key = instance_key(ob);
        if !is_running(&key) {
            continue;
        }
        let used = last_used(ob);
        // No last_used record = started outside our tracking; treat start
        // time as now rather than killing it immediately.
        if used == 0 {
            touch_last_used(ob);
            kept.push(s(&ob.id));
            continue;
        }
        if now - used >= limit {
            let _ = stop_key(&key);
            slept.push(obj(vec![
                ("id", s(&ob.id)),
                ("kind", s(&ob.kind)),
                ("idle_secs", n(now - used)),
            ]));
        } else {
            kept.push(s(&ob.id));
        }
    }
    obj(vec![
        ("ok", b(true)),
        ("slept", arr(slept)),
        ("kept_running", arr(kept)),
    ])
}

// -------------------------------------------------------- config builders

fn etc_helper_dir(outbound: &Outbound) -> PathBuf {
    util::home_dir()
        .join("etc")
        .join("helpers")
        .join(util::slug(&outbound.id))
}

fn xray_config(state: &State, ob: &Outbound) -> Result<J, String> {
    let port = socks_port(state, ob).unwrap_or(19300);
    let proto = {
        let p = ob.extra.get_str("protocol");
        if p.is_empty() { "vless" } else { p }
    };
    let security = if ob.security.is_empty() {
        ob.extra.get_str("security").to_string()
    } else {
        ob.security.clone()
    };
    let mut stream: Vec<(&str, J)> = vec![("network", s(if ob.transport.is_empty() { "tcp" } else { &ob.transport }))];
    if security == "tls" || security == "reality" {
        stream.push(("security", s(&security)));
        if security == "tls" {
            stream.push((
                "tlsSettings",
                obj(vec![
                    ("serverName", s(if ob.sni.is_empty() { &ob.host } else { &ob.sni })),
                    ("fingerprint", s(if ob.fingerprint.is_empty() { "chrome" } else { &ob.fingerprint })),
                    ("allowInsecure", b(ob.extra.get_bool("allow_insecure"))),
                ]),
            ));
        } else {
            stream.push((
                "realitySettings",
                obj(vec![
                    ("serverName", s(if ob.sni.is_empty() { &ob.host } else { &ob.sni })),
                    ("fingerprint", s(if ob.fingerprint.is_empty() { "chrome" } else { &ob.fingerprint })),
                    ("publicKey", s(&ob.public_key)),
                    ("shortId", s(&ob.short_id)),
                ]),
            ));
        }
    }
    if ob.transport == "ws" {
        stream.push((
            "wsSettings",
            obj(vec![
                ("path", s(if ob.path.is_empty() { "/" } else { &ob.path })),
                (
                    "headers",
                    obj(vec![(
                        "Host",
                        s(if ob.ws_host.is_empty() { &ob.host } else { &ob.ws_host }),
                    )]),
                ),
            ]),
        ));
    }
    if ob.transport == "grpc" {
        stream.push((
            "grpcSettings",
            obj(vec![("serviceName", s(&ob.service_name))]),
        ));
    }

    let user = obj(vec![
        ("id", s(&ob.uuid)),
        ("encryption", s("none")),
        ("flow", s(&ob.flow)),
    ]);
    let settings = match proto {
        "vless" | "vmess" => obj(vec![(
            "vnext",
            arr(vec![obj(vec![
                ("address", s(&ob.host)),
                ("port", n(ob.port as i64)),
                ("users", arr(vec![user])),
            ])]),
        )]),
        "trojan" => obj(vec![(
            "servers",
            arr(vec![obj(vec![
                ("address", s(&ob.host)),
                ("port", n(ob.port as i64)),
                ("password", s(&ob.password)),
            ])]),
        )]),
        "shadowsocks" => obj(vec![(
            "servers",
            arr(vec![obj(vec![
                ("address", s(&ob.host)),
                ("port", n(ob.port as i64)),
                ("method", s({
                    let m = ob.extra.get_str("method");
                    if m.is_empty() { "aes-256-gcm" } else { m }
                })),
                ("password", s(&ob.password)),
            ])]),
        )]),
        "socks" | "http" => obj(vec![(
            "servers",
            arr(vec![obj(vec![
                ("address", s(&ob.host)),
                ("port", n(ob.port as i64)),
                (
                    "users",
                    if ob.username.is_empty() {
                        arr(vec![])
                    } else {
                        arr(vec![obj(vec![
                            ("user", s(&ob.username)),
                            ("pass", s(&ob.password)),
                        ])])
                    },
                ),
            ])]),
        )]),
        other => return Err(format!("xray outbound: unsupported protocol '{}'", other)),
    };
    if ob.host.is_empty() || (ob.port as i64) <= 0 {
        return Err("xray outbound needs host and port".to_string());
    }
    Ok(obj(vec![
        ("log", obj(vec![("loglevel", s("warning"))])),
        (
            "inbounds",
            arr(vec![obj(vec![
                ("tag", s("socks-in")),
                ("listen", s("127.0.0.1")),
                ("port", n(port)),
                ("protocol", s("socks")),
                ("settings", obj(vec![("auth", s("noauth")), ("udp", b(true))])),
            ])]),
        ),
        (
            "outbounds",
            arr(vec![
                obj(vec![
                    ("tag", s("proxy")),
                    ("protocol", s(proto)),
                    ("settings", settings),
                    ("streamSettings", obj(stream)),
                ]),
                obj(vec![("tag", s("direct")), ("protocol", s("freedom"))]),
            ]),
        ),
    ]))
}

/// Start (or wake) the helper process backing an outbound.
/// Non-helper kinds are a no-op success with a note.
pub fn start_helper_result(state: &State, outbound: &Outbound) -> Result<J, String> {
    if !is_helper_kind(&outbound.kind) {
        return Ok(obj(vec![
            ("ok", b(true)),
            ("id", s(&outbound.id)),
            ("kind", s(&outbound.kind)),
            ("note", s("not a helper kind; nothing to start")),
        ]));
    }
    let helper = helper_name_for(&outbound.kind).unwrap();
    let bin = ensure_helper(helper)?;
    let key = instance_key(outbound);
    let port = socks_port(state, outbound).unwrap_or(0);
    let dir = etc_helper_dir(outbound);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let args: Vec<String> = match outbound.kind.as_str() {
        "tor" => {
            let data = dir.join("tor-data");
            fs::create_dir_all(&data).map_err(|e| e.to_string())?;
            let mut a = vec![
                "--SocksPort".into(),
                format!("127.0.0.1:{}", port),
                "--DataDirectory".into(),
                data.display().to_string(),
                "--ClientOnly".into(),
                "1".into(),
            ];
            // Per-instance exit country: region field or extra.country,
            // 2-letter code (e.g. DE). StrictNodes pins it.
            let country = {
                let c = if !outbound.region.trim().is_empty() {
                    outbound.region.trim().to_string()
                } else {
                    outbound.extra.get_str("country").trim().to_string()
                };
                c.to_lowercase()
            };
            if country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()) {
                a.push("--ExitNodes".into());
                a.push(format!("{{{}}}", country));
                a.push("--StrictNodes".into());
                a.push("1".into());
            }
            a
        }
        "psiphon" => {
            // Full public-client bootstrap config (same defaults
            // Grandgetta ships and proved on Altare): empty
            // PropagationChannelId made tunnel-core exit at startup
            // ("propagation channel ID is missing"). extra overrides win.
            let region = {
                let r = if !outbound.region.trim().is_empty() {
                    outbound.region.trim().to_string()
                } else {
                    outbound.extra.get_str("country").trim().to_string()
                };
                r.to_uppercase()
            };
            let chan = {
                let v = outbound.extra.get_str("propagation_channel_id");
                if v.is_empty() { "92AACC5BABE0944C" } else { v }
            };
            let sponsor = {
                let v = outbound.extra.get_str("sponsor_id");
                if v.is_empty() { "1BC527D3D09985CF" } else { v }
            };
            let urls = |suffix: &str| {
                arr(
                    [
                        "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/",
                        "https://www.blogsfmcancercitizen.com/web/mjr4-p23r-puwl/",
                        "https://www.herbxdiiincorporated.com/web/mjr4-p23r-puwl/",
                        "https://www.xydiamonddbexpert.com/web/mjr4-p23r-puwl/",
                    ]
                    .iter()
                    .map(|base| {
                        obj(vec![
                            ("URL", s(&util::b64_encode(format!("{}{}", base, suffix).as_bytes()))),
                            ("OnlyAfterAttempts", n(0)),
                            ("SkipVerify", b(false)),
                        ])
                    })
                    .collect(),
                )
            };
            let cfg = obj(vec![
                ("PropagationChannelId", s(chan)),
                ("SponsorId", s(sponsor)),
                ("RemoteServerListURLs", urls("server_list_compressed")),
                ("ObfuscatedServerListRootURLs", urls("osl")),
                (
                    "RemoteServerListSignaturePublicKey",
                    s("MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="),
                ),
                (
                    "ServerEntrySignaturePublicKey",
                    s("sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="),
                ),
                (
                    "ExchangeObfuscationKey",
                    s("DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU="),
                ),
                ("UseIndistinguishableTLS", b(true)),
                ("LocalSocksProxyPort", n(port)),
                ("DisableLocalHTTPProxy", b(true)),
                // Interface NAME, not IP; empty = loopback default.
                // "127.0.0.1" here killed tunnel-core on Altare.
                ("ListenInterface", s("")),
                ("EgressRegion", s(&region)),
                ("DataRootDirectory", s(&dir.display().to_string())),
                ("EstablishTunnelTimeoutSeconds", n(0)),
                ("EmitDiagnosticNotices", b(true)),
                ("EmitBytesTransferred", b(false)),
            ]);
            let cfg_path = dir.join("psiphon.config");
            let _ = fs::write(&cfg_path, cfg.pretty());
            vec!["-config".into(), cfg_path.display().to_string()]
        }
        "awg" => {
            let wg = if !outbound.wg_config.is_empty() {
                outbound.wg_config.clone()
            } else if let Some(p) = outbound.profiles.first() {
                p.wg_config.clone()
            } else {
                String::new()
            };
            if wg.trim().is_empty() {
                return Err("awg outbound has no wg_config/profile to run wireproxy-awg with".into());
            }
            let mut conf = wg;
            if !conf.contains("[Socks5]") {
                conf.push_str(&format!(
                    "\n[Socks5]\nBindAddress = 127.0.0.1:{}\n",
                    port
                ));
            }
            let cfg_path = dir.join("wireproxy.conf");
            let _ = fs::write(&cfg_path, &conf);
            vec!["-c".into(), cfg_path.display().to_string()]
        }
        "openvpn" => {
            if outbound.ovpn_config.trim().is_empty() {
                return Err("openvpn outbound has no ovpn_config".into());
            }
            // Honest limitation: OpenVPN normally needs a TUN device + root
            // (or CAP_NET_ADMIN) and does not itself expose a SOCKS proxy.
            // We start it as configured; in a no-root sandbox it will usually
            // exit and spawn_detached reports the log tail as the error.
            // extra.openvpn_args (space-separated) is appended for admins
            // with a working userspace setup (e.g. --dev null + plugin).
            let cfg_path = dir.join("client.ovpn");
            let _ = fs::write(&cfg_path, &outbound.ovpn_config);
            let mut a = vec![
                "--config".to_string(),
                cfg_path.display().to_string(),
                "--verb".to_string(),
                "3".to_string(),
            ];
            for extra in outbound.extra.get_str("openvpn_args").split_whitespace() {
                a.push(extra.to_string());
            }
            a
        }
        "xray" => {
            let cfg = xray_config(state, outbound)?;
            let cfg_path = dir.join("xray.json");
            let _ = fs::write(&cfg_path, cfg.pretty());
            vec![
                "run".into(),
                "-config".into(),
                cfg_path.display().to_string(),
            ]
        }
        _ => unreachable!(),
    };

    // Stale process from an older config/port (e.g. pre-0.2.5 shared
    // psiphon port): alive but not listening on this instance's port
    // means restart it, never report the zombie as running.
    if is_running(&key) && port > 0 && !port_listening(port) {
        std::thread::sleep(Duration::from_millis(600));
        if is_running(&key) && !port_listening(port) {
            let _ = stop_key(&key);
        }
    }
    let pid = spawn_detached(&key, &bin, &args, &[])?;
    touch_last_used(outbound);
    // Wait for the SOCKS port: "running" without listening is the
    // exact false-ok that left variants dead. Tor/Psiphon open their
    // local proxy early; tunnel bootstrap continues after.
    let mut listening = port <= 0 || port_listening(port);
    if !listening && matches!(outbound.kind.as_str(), "tor" | "psiphon" | "awg" | "xray") {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if !pid_alive(pid) {
                break;
            }
            if port_listening(port) {
                listening = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    if !pid_alive(pid) {
        return Err(format!(
            "{} helper exited; last log lines:\n{}",
            outbound.kind,
            tail_file(&log_dir().join(format!("{}.log", key)), 15)
        ));
    }
    Ok(obj(vec![
        ("ok", b(listening)),
        ("id", s(&outbound.id)),
        ("kind", s(&outbound.kind)),
        ("helper", s(helper)),
        ("pid", n(pid)),
        ("socks_port", n(port)),
        ("running", b(pid_alive(pid))),
        ("listening", b(listening)),
        (
            "error",
            s(if listening {
                ""
            } else {
                "helper running but SOCKS port not listening yet; check helper log"
            }),
        ),
    ]))
}

pub fn stop_helper_result(outbound: &Outbound) -> Result<J, String> {
    if !is_helper_kind(&outbound.kind) {
        return Ok(obj(vec![
            ("ok", b(true)),
            ("id", s(&outbound.id)),
            ("kind", s(&outbound.kind)),
            ("note", s("not a helper kind; nothing to stop")),
        ]));
    }
    let mut j = stop_key(&instance_key(outbound))?;
    if let J::Obj(ref mut pairs) = j {
        pairs.push(("id".into(), s(&outbound.id)));
        pairs.push(("kind".into(), s(&outbound.kind)));
    }
    Ok(j)
}

// CLI-facing wrappers: errors become {ok:false,error} objects.
pub fn start_helper(state: &State, outbound: &Outbound) -> J {
    match start_helper_result(state, outbound) {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("id", s(&outbound.id)),
            ("kind", s(&outbound.kind)),
            ("error", s(&e)),
        ]),
    }
}
pub fn stop_helper(_state: &State, outbound: &Outbound) -> J {
    match stop_helper_result(outbound) {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("id", s(&outbound.id)),
            ("kind", s(&outbound.kind)),
            ("error", s(&e)),
        ]),
    }
}
pub fn start_outbound(state: &State, outbound: &Outbound) -> J {
    start_helper(state, outbound)
}
pub fn stop_outbound(state: &State, outbound: &Outbound) -> J {
    stop_helper(state, outbound)
}
pub fn wake(state: &State, outbound: &Outbound) -> J {
    start_helper(state, outbound)
}
pub fn sleep(state: &State, outbound: &Outbound) -> J {
    stop_helper(state, outbound)
}

pub fn helper_instance_status(state: &State, outbound: &Outbound) -> J {
    let key = instance_key(outbound);
    let pid = read_pid(&key).unwrap_or(0);
    let running = pid_alive(pid);
    let needed = is_attached_helper(state, outbound);
    let port = socks_port(state, outbound).unwrap_or(0);
    let listening = running && port > 0 && port_listening(port);
    let helper_present = helper_name_for(&outbound.kind)
        .map(|h| find_helper(h).is_some())
        .unwrap_or(false);
    let error = if needed && !helper_present {
        "helper binary missing; sync downloads it or install on PATH"
    } else if needed && !running {
        "attached helper not running; sync/serve autostart should start it"
    } else if needed && running && !listening {
        "helper running but SOCKS port not listening"
    } else {
        ""
    };
    obj(vec![
        ("id", s(&outbound.id)),
        ("name", s(&outbound.name)),
        ("kind", s(&outbound.kind)),
        ("helper", b(is_helper_kind(&outbound.kind))),
        ("needed", b(needed)),
        ("attached", b(needed)),
        ("helper_present", b(helper_present)),
        ("running", b(running)),
        ("listening", b(listening)),
        ("pid", n(pid)),
        ("socks_port", n(port)),
        ("last_used", n(last_used(outbound))),
        ("error", s(error)),
    ])
}

// ------------------------------------------------------------- test probe

fn curl_exit_ip(proxy_args: &[String]) -> (Option<String>, i64, String) {
    let start = Instant::now();
    let mut cmd = Command::new("curl");
    // Generous: first Tor circuit / Psiphon tunnel after wake is slow.
    cmd.args(["-s", "--max-time", "45", "--connect-timeout", "20"]);
    cmd.args(proxy_args);
    cmd.arg("https://api.ipify.org");
    match cmd.output() {
        Ok(out) => {
            let ms = start.elapsed().as_millis() as i64;
            let body = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && !body.is_empty() && body.len() <= 64 {
                (Some(body), ms, String::new())
            } else {
                (
                    None,
                    ms,
                    format!(
                        "curl exit {}: {}",
                        out.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                )
            }
        }
        Err(e) => (None, start.elapsed().as_millis() as i64, format!("cannot run curl: {}", e)),
    }
}

fn clash_delay(tag: &str) -> (Option<i64>, String) {
    // sing-box clash_api (see singbox.rs): GET /proxies/<tag>/delay
    let url = format!(
        "http://127.0.0.1:19090/proxies/{}/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000",
        tag
    );
    match Command::new("curl")
        .args(["-s", "--max-time", "8", &url])
        .output()
    {
        Ok(out) => {
            let body = String::from_utf8_lossy(&out.stdout).to_string();
            match J::parse(&body) {
                Ok(j) => {
                    let d = j.get_i64("delay");
                    if d > 0 {
                        (Some(d), String::new())
                    } else {
                        (None, format!("clash delay for {}: {}", tag, body.trim()))
                    }
                }
                Err(_) => (None, format!("clash_api unreachable or bad reply for {}: {}", tag, body.trim())),
            }
        }
        Err(e) => (None, format!("cannot run curl: {}", e)),
    }
}

/// Probe an outbound's exit IP / latency. Honest errors: a stopped helper, a
/// dead proxy or an unreachable clash_api is reported, not papered over.
pub fn test_outbound(state: &State, outbound: &Outbound) -> J {
    touch_last_used(outbound);
    let base = |ok: bool, exit_ip: &str, latency: i64, error: &str, profiles: Vec<J>| {
        obj(vec![
            ("ok", b(ok)),
            ("id", s(&outbound.id)),
            ("name", s(&outbound.name)),
            ("kind", s(&outbound.kind)),
            ("exit_ip", s(exit_ip)),
            ("latency_ms", n(latency)),
            ("error", s(error)),
            ("profiles", arr(profiles)),
        ])
    };

    match outbound.kind.as_str() {
        "direct" => {
            let (ip, ms, err) = curl_exit_ip(&[]);
            base(ip.is_some(), ip.as_deref().unwrap_or(""), ms, &err, vec![])
        }
        "socks" => {
            let mut a = vec![
                "--socks5-hostname".to_string(),
                format!("{}:{}", outbound.host, outbound.port),
            ];
            if !outbound.username.is_empty() {
                a.push("--proxy-user".into());
                a.push(format!("{}:{}", outbound.username, outbound.password));
            }
            let (ip, ms, err) = curl_exit_ip(&a);
            base(ip.is_some(), ip.as_deref().unwrap_or(""), ms, &err, vec![])
        }
        "http" => {
            let mut a = vec![
                "--proxy".to_string(),
                format!("http://{}:{}", outbound.host, outbound.port),
            ];
            if !outbound.username.is_empty() {
                a.push("--proxy-user".into());
                a.push(format!("{}:{}", outbound.username, outbound.password));
            }
            let (ip, ms, err) = curl_exit_ip(&a);
            base(ip.is_some(), ip.as_deref().unwrap_or(""), ms, &err, vec![])
        }
        "tor" | "psiphon" | "awg" | "openvpn" | "xray" => {
            let key = instance_key(outbound);
            if !is_running(&key) {
                // Test wakes the helper itself; demanding a manual wake
                // first was the live Tor failure.
                let wake = start_helper(state, outbound);
                if !wake.get_bool("ok") {
                    return base(
                        false,
                        "",
                        0,
                        &format!(
                            "{} helper wake failed: {}",
                            outbound.kind,
                            wake.get_str("error")
                        ),
                        vec![],
                    );
                }
            }
            let port = socks_port(state, outbound).unwrap_or(0);
            let (ip, ms, err) = curl_exit_ip(&[
                "--socks5-hostname".to_string(),
                format!("127.0.0.1:{}", port),
            ]);
            base(ip.is_some(), ip.as_deref().unwrap_or(""), ms, &err, vec![])
        }
        "wireguard" | "warp" => {
            // WG lives inside sing-box; probe via clash_api delay. Per-profile
            // tags follow singbox.rs convention out-<id> (urltest group) and
            // out-<id>-<profile-slug> for members when present.
            let mut profiles = Vec::new();
            let mut best: Option<i64> = None;
            let mut first_err = String::new();
            if outbound.profiles.is_empty() {
                let (d, err) = clash_delay(&format!("out-{}", outbound.id));
                if let Some(d) = d {
                    best = Some(d);
                } else {
                    first_err = err;
                }
            } else {
                for p in &outbound.profiles {
                    let tag = format!("out-{}-{}", outbound.id, util::slug(&p.name));
                    let (d, err) = clash_delay(&tag);
                    if let Some(d) = d {
                        best = Some(best.map(|x: i64| x.min(d)).unwrap_or(d));
                    } else if first_err.is_empty() {
                        first_err = err;
                    }
                    profiles.push(obj(vec![
                        ("name", s(&p.name)),
                        ("tag", s(&tag)),
                        ("delay_ms", n(d.unwrap_or(0))),
                        ("ok", b(d.is_some())),
                    ]));
                }
            }
            match best {
                Some(d) => base(true, "", d, "", profiles),
                None => base(
                    false,
                    "",
                    0,
                    &format!(
                        "no WireGuard profile answered via clash_api (is sing-box running and synced?): {}",
                        first_err
                    ),
                    profiles,
                ),
            }
        }
        other => base(false, "", 0, &format!("unknown outbound kind: {}", other), vec![]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflared_pin_and_version_compare() {
        let def = helper_def("cloudflared").unwrap();
        assert_eq!(def.version, "2026.12.2");
        assert!(def.url.contains("{version}"));
        assert_eq!(def.sha256_amd64.len(), 64);
        assert_eq!(def.sha256_arm64.len(), 64);
        let old = parse_version_tuple("cloudflared version 2025.5.0 (built 2025-05-01)").unwrap();
        let pin = parse_version_tuple(def.version).unwrap();
        assert!(old < pin);
        assert_eq!(
            parse_version_tuple("cloudflared version 2026.12.2"),
            Some((2026, 12, 2, 0))
        );
        assert!(parse_version_tuple("no version here").is_none());
    }

    #[test]
    fn builtin_extract_zip_and_targz_no_unzip() {
        // Fixtures generated with python zipfile (deflate) / tarfile.
        let dir = std::env::temp_dir().join(format!("ach-extract-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let zip = util::b64_decode("UEsDBBQAAAAIAApcnV3K0N+2IAAAAEAGAAAEAAAAeHJheXNz9HbVjQhyjNR18vRzDIp0G+WP8kf5o/xR/iifCD4AUEsDBBQAAAAIAApcnV3r3qHwFwAAAIgTAAAJAAAAZ2VvaXAuZGF07cExAQAAAMKgeOvfyBR+QAEAAAAAbwNQSwECFAMUAAAACAAKXJ1dytDftiAAAABABgAABAAAAAAAAAAAAAAAgAEAAAAAeHJheVBLAQIUAxQAAAAIAApcnV3r3qHwFwAAAIgTAAAJAAAAAAAAAAAAAACAAUIAAABnZW9pcC5kYXRQSwUGAAAAAAIAAgBpAAAAgAAAAAAA").unwrap();
        let zp = dir.join("x.zip");
        fs::write(&zp, &zip).unwrap();
        let stage = dir.join("z");
        fs::create_dir_all(&stage).unwrap();
        extract_archive(&zp, "zip", &stage).unwrap();
        assert_eq!(fs::read(stage.join("xray")).unwrap(), b"FAKE-XRAY-BINARY".repeat(100));
        assert_eq!(fs::read(stage.join("geoip.dat")).unwrap().len(), 5000);

        let tgz = util::b64_decode("H4sIAESaM2sC/+3NwQqCQBCA4XmUXmByF0Y7J6REUIcuXY0gBFNwE3z8lpIOXQUv/R8L87NzmFC3d712o/q1jy/Vpm6HUavHLbMkTEuZx0WZ2XtGv9NS+/bn35vzG1k5WcAQnlUfz8t/KraHnZ73xzI/XWiapmmapun5LQAAAAAAAAAAAACwkBfclxkUACgAAA==").unwrap();
        let tp = dir.join("s.tar.gz");
        fs::write(&tp, &tgz).unwrap();
        let stage2 = dir.join("t");
        fs::create_dir_all(&stage2).unwrap();
        extract_archive(&tp, "tar.gz", &stage2).unwrap();
        assert_eq!(
            fs::read(stage2.join("sing-box-1.11.15-linux-amd64/sing-box")).unwrap(),
            b"FAKE-SINGBOX".repeat(200)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_instance_ports_and_pins() {
        let mut st = State::default();
        for (id, kind) in [
            ("tor", "tor"), ("tor-2", "tor"), ("psiphon", "psiphon"),
            ("psiphon-2", "psiphon"), ("psiphon-3", "psiphon"),
        ] {
            st.outbounds.push(Outbound {
                id: id.into(),
                name: id.into(),
                kind: kind.into(),
                ..Default::default()
            });
        }
        let ports: Vec<i64> = st
            .outbounds
            .iter()
            .filter(|o| o.kind != "direct")
            .map(|o| socks_port(&st, o).unwrap())
            .collect();
        assert_eq!(ports, vec![9050, 9051, 18081, 18082, 18083]);
        let psi = helper_def("psiphon").unwrap();
        assert!(psi.url.contains("5ef8dc79dc7cb19b0db998bbe6c595e856f49439"));
        assert_eq!(psi.sha256_amd64.len(), 64);
        let wg = helper_def("wireproxy-awg").unwrap();
        assert_eq!(wg.version, "v1.0.18");
        assert_eq!(wg.sha256_amd64.len(), 64);
        assert_eq!(wg.sha256_arm64.len(), 64);
    }
}
