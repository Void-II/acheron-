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
        version: "1.11.15",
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
        // wireproxy (pufferffish/wireproxy) with AmneziaWG support is the
        // "wireproxy-awg" build. Upstream wireproxy releases do not publish a
        // stable asset name we can pin confidently, so a URL must be supplied
        // via ACH_HELPER_URL_WIREPROXY_AWG (or drop the binary into bin/).
        name: "wireproxy-awg",
        version: "unpinned",
        bin: "wireproxy-awg",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://github.com/pufferffish/wireproxy (AmneziaWG fork/build)",
        sha256_amd64: "",
        sha256_arm64: "",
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
        // Psiphon tunnel core binaries are published in
        // Psiphon-Labs/psiphon-tunnel-core-binaries; asset naming/branch is
        // not a versioned release, so we require ACH_HELPER_URL_PSIPHON
        // rather than pinning a moving target silently.
        name: "psiphon",
        version: "unpinned",
        bin: "psiphon-tunnel-core",
        url: "",
        archive: "raw",
        inner: "",
        source: "https://github.com/Psiphon-Labs/psiphon-tunnel-core-binaries",
        sha256_amd64: "",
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
            let res = if archive == "tar.gz" {
                Command::new("tar")
                    .arg("-xzf")
                    .arg(&tmp)
                    .arg("-C")
                    .arg(&stage)
                    .output()
            } else {
                Command::new("unzip")
                    .args(["-o", "-q"])
                    .arg(&tmp)
                    .arg("-d")
                    .arg(&stage)
                    .output()
            };
            let out = res.map_err(|e| {
                format!(
                    "cannot run {} to extract {}: {}",
                    if archive == "tar.gz" { "tar" } else { "unzip" },
                    def.name,
                    e
                )
            })?;
            if !out.status.success() {
                let _ = fs::remove_dir_all(&stage);
                let _ = fs::remove_file(&tmp);
                return Err(format!(
                    "extracting {} failed: {}",
                    def.name,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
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
/// singbox.rs routing: tor 9050, psiphon 19081, awg 19100+idx,
/// openvpn 19200+idx, xray 19300+idx (idx = index in state.outbounds).
pub fn socks_port(state: &State, outbound: &Outbound) -> Option<i64> {
    let idx = state
        .outbounds
        .iter()
        .position(|o| o.id == outbound.id)
        .unwrap_or(0) as i64;
    match outbound.kind.as_str() {
        "tor" => Some(9050),
        "psiphon" => Some(19081),
        "awg" => Some(if outbound.extra.get_i64("socks_port") > 0 {
            outbound.extra.get_i64("socks_port")
        } else {
            19100 + idx
        }),
        "openvpn" => Some(if outbound.extra.get_i64("socks_port") > 0 {
            outbound.extra.get_i64("socks_port")
        } else {
            19200 + idx
        }),
        "xray" => Some(if outbound.extra.get_i64("socks_port") > 0 {
            outbound.extra.get_i64("socks_port")
        } else {
            19300 + idx
        }),
        _ => None,
    }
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
    let child = if Path::new("/usr/bin/setsid").exists() || Path::new("/bin/setsid").exists() {
        let mut c = Command::new("setsid");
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
            vec![
                "--SocksPort".into(),
                format!("127.0.0.1:{}", port),
                "--DataDirectory".into(),
                data.display().to_string(),
                "--ClientOnly".into(),
                "1".into(),
            ]
        }
        "psiphon" => {
            // Psiphon tunnel core client config. PropagationChannelId /
            // SponsorId embedded values come from extra if the admin has
            // them; without them psiphon may refuse to connect — that shows
            // up honestly in logs/helper-<id>.log, we do not fake it.
            let cfg = obj(vec![
                ("LocalSocksProxyPort", n(port)),
                ("LocalHttpProxyPort", n(0)),
                ("EgressRegion", s(&outbound.region)),
                (
                    "PropagationChannelId",
                    s(outbound.extra.get_str("propagation_channel_id")),
                ),
                ("SponsorId", s(outbound.extra.get_str("sponsor_id"))),
                ("DataRootDirectory", s(&dir.display().to_string())),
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

    let pid = spawn_detached(&key, &bin, &args, &[])?;
    touch_last_used(outbound);
    Ok(obj(vec![
        ("ok", b(true)),
        ("id", s(&outbound.id)),
        ("kind", s(&outbound.kind)),
        ("helper", s(helper)),
        ("pid", n(pid)),
        ("socks_port", n(port)),
        ("running", b(pid_alive(pid))),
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
    obj(vec![
        ("id", s(&outbound.id)),
        ("name", s(&outbound.name)),
        ("kind", s(&outbound.kind)),
        ("helper", b(is_helper_kind(&outbound.kind))),
        ("running", b(pid_alive(pid))),
        ("pid", n(pid)),
        ("socks_port", n(socks_port(state, outbound).unwrap_or(0))),
        ("last_used", n(last_used(outbound))),
    ])
}

// ------------------------------------------------------------- test probe

fn curl_exit_ip(proxy_args: &[String]) -> (Option<String>, i64, String) {
    let start = Instant::now();
    let mut cmd = Command::new("curl");
    cmd.args(["-s", "--max-time", "15", "--connect-timeout", "8"]);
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
                return base(
                    false,
                    "",
                    0,
                    &format!(
                        "{} helper is not running; wake/start it first (acheron api outbounds wake {})",
                        outbound.kind, outbound.id
                    ),
                    vec![],
                );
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
}
