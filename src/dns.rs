// dns.rs — DNS tunnel servers (dnstt / slipstream / vaydns).
//
// A DNS tunnel turns DNS queries for a delegated subdomain into a TCP stream
// to a local upstream service (typically a sing-box inbound, e.g. a plain
// TCP/WS inbound on 127.0.0.1:<upstream_port>). The public side needs NS
// delegation — see docs/api.md "DNS tunnels & NS delegation".
//
// Honesty: start() only succeeds if the helper binary exists (downloaded via
// helpers::ensure_helper or already present) and the process stays alive.

use crate::helpers;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::{DnsTunnel, State};
use crate::util;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub const KINDS: &[&str] = &["dnstt", "slipstream", "vaydns"];

fn helper_name(kind: &str) -> Option<&'static str> {
    match kind {
        "dnstt" => Some("dnstt-server"),
        "slipstream" => Some("slipstream-server"),
        "vaydns" => Some("vaydns"),
        _ => None,
    }
}

pub fn validate(t: &DnsTunnel) -> Result<(), String> {
    if !KINDS.contains(&t.kind.as_str()) {
        return Err(format!(
            "dns tunnel kind must be one of dnstt|slipstream|vaydns, got '{}'",
            t.kind
        ));
    }
    if t.domain.trim().is_empty() || !util::valid_host(t.domain.trim()) {
        return Err(format!("dns tunnel domain is not a valid hostname: '{}'", t.domain));
    }
    if !t.domain.contains('.') {
        return Err(format!(
            "dns tunnel domain '{}' must be a delegated subdomain, e.g. t.example.com",
            t.domain
        ));
    }
    let listen = t.listen_port as i64;
    let upstream = t.upstream_port as i64;
    if !(1..=65535).contains(&listen) {
        return Err(format!("dns tunnel listen_port out of range: {}", listen));
    }
    if !(1..=65535).contains(&upstream) {
        return Err(format!("dns tunnel upstream_port out of range: {}", upstream));
    }
    if listen == upstream {
        return Err("dns tunnel listen_port and upstream_port must differ".into());
    }
    Ok(())
}

pub fn key(t: &DnsTunnel) -> String {
    format!("dns-{}", util::slug(&t.id))
}

fn etc_dir(t: &DnsTunnel) -> PathBuf {
    util::home_dir().join("etc").join("dns").join(util::slug(&t.id))
}

/// dnstt public key (hex) if a keypair has been generated for this tunnel.
/// Clients need it; it is not secret.
pub fn public_key(t: &DnsTunnel) -> String {
    let p = etc_dir(t).join("server.pub");
    fs::read_to_string(p)
        .map(|x| x.trim().to_string())
        .unwrap_or_default()
}

fn ensure_dnstt_key(t: &DnsTunnel, bin: &std::path::Path) -> Result<(PathBuf, String), String> {
    let dir = etc_dir(t);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let priv_path = dir.join("server.key");
    let pub_path = dir.join("server.pub");
    if !priv_path.is_file() {
        let out = Command::new(bin)
            .args(["-gen-key", "-privkey-file"])
            .arg(&priv_path)
            .arg("-pubkey-file")
            .arg(&pub_path)
            .output()
            .map_err(|e| format!("run dnstt-server -gen-key: {}", e))?;
        if !out.status.success() || !priv_path.is_file() {
            return Err(format!(
                "dnstt key generation failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok((priv_path, public_key(t)))
}

/// Start one DNS tunnel server. Validates first; helper download errors and
/// immediate-exit errors are returned verbatim.
pub fn start_result(t: &DnsTunnel) -> Result<J, String> {
    validate(t)?;
    let helper = helper_name(&t.kind).unwrap();
    let bin = helpers::ensure_helper(helper)?;
    let listen = t.listen_port as i64;
    let upstream = t.upstream_port as i64;
    let dir = etc_dir(t);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let mut pubkey = String::new();
    let args: Vec<String> = match t.kind.as_str() {
        "dnstt" => {
            let (priv_path, pk) = ensure_dnstt_key(t, &bin)?;
            pubkey = pk;
            vec![
                "-udp".into(),
                format!(":{}", listen),
                "-privkey-file".into(),
                priv_path.display().to_string(),
                t.domain.clone(),
                format!("127.0.0.1:{}", upstream),
            ]
        }
        "slipstream" => vec![
            "--dns-listen-port".into(),
            listen.to_string(),
            "--domain".into(),
            t.domain.clone(),
            "--target-address".into(),
            format!("127.0.0.1:{}", upstream),
        ],
        "vaydns" => vec![
            "-domain".into(),
            t.domain.clone(),
            "-listen".into(),
            format!(":{}", listen),
            "-upstream".into(),
            format!("127.0.0.1:{}", upstream),
        ],
        _ => unreachable!(),
    };

    let pid = helpers::spawn_detached(&key(t), &bin, &args, &[])?;
    Ok(obj(vec![
        ("ok", b(true)),
        ("id", s(&t.id)),
        ("name", s(&t.name)),
        ("kind", s(&t.kind)),
        ("domain", s(&t.domain)),
        ("listen_port", n(listen)),
        ("upstream_port", n(upstream)),
        ("pid", n(pid)),
        ("running", b(helpers::pid_alive(pid))),
        ("public_key", s(&pubkey)),
    ]))
}

pub fn stop_result(t: &DnsTunnel) -> Result<J, String> {
    let mut j = helpers::stop_key(&key(t))?;
    if let J::Obj(ref mut pairs) = j {
        pairs.push(("id".into(), s(&t.id)));
        pairs.push(("kind".into(), s(&t.kind)));
    }
    Ok(j)
}

pub fn stop_id(id: &str) -> Result<J, String> {
    helpers::stop_key(&format!("dns-{}", util::slug(id)))
}

pub fn restart(t: &DnsTunnel) -> J {
    let _ = stop_result(t);
    start(t)
}

/// CLI-facing wrappers: errors become {ok:false,error} objects.
pub fn start(t: &DnsTunnel) -> J {
    match start_result(t) {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("id", s(&t.id)),
            ("kind", s(&t.kind)),
            ("error", s(&e)),
        ]),
    }
}
pub fn stop(t: &DnsTunnel) -> J {
    match stop_result(t) {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("id", s(&t.id)),
            ("kind", s(&t.kind)),
            ("error", s(&e)),
        ]),
    }
}

pub fn status(t: &DnsTunnel) -> J {
    let pid = helpers::read_pid(&key(t)).unwrap_or(0);
    obj(vec![
        ("id", s(&t.id)),
        ("name", s(&t.name)),
        ("kind", s(&t.kind)),
        ("domain", s(&t.domain)),
        ("listen_port", n(t.listen_port as i64)),
        ("upstream_port", n(t.upstream_port as i64)),
        ("enabled", b(t.enabled)),
        ("running", b(helpers::pid_alive(pid))),
        ("pid", n(pid)),
        (
            "helper_present",
            b(helper_name(&t.kind)
                .map(|h| helpers::find_helper(h).is_some())
                .unwrap_or(false)),
        ),
        ("public_key", s(&public_key(t))),
    ])
}

pub fn status_all(state: &State) -> J {
    obj(vec![
        ("ok", b(true)),
        (
            "dns_tunnels",
            arr(state.dns_tunnels.iter().map(status).collect()),
        ),
    ])
}

pub fn start_all_enabled(state: &State) -> J {
    let mut results = Vec::new();
    for t in &state.dns_tunnels {
        if t.enabled {
            match start_result(t) {
                Ok(j) => results.push(j),
                Err(e) => results.push(obj(vec![
                    ("ok", b(false)),
                    ("id", s(&t.id)),
                    ("error", s(&e)),
                ])),
            }
        }
    }
    obj(vec![("ok", b(true)), ("results", arr(results))])
}

pub fn stop_all(state: &State) -> J {
    let mut results = Vec::new();
    for t in &state.dns_tunnels {
        match stop_result(t) {
            Ok(j) => results.push(j),
            Err(e) => results.push(obj(vec![
                ("ok", b(false)),
                ("id", s(&t.id)),
                ("error", s(&e)),
            ])),
        }
    }
    obj(vec![("ok", b(true)), ("results", arr(results))])
}
