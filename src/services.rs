// services.rs — process supervision without root/systemd.
//
// Everything is a detached child tracked by a pidfile in run/ and a log in
// logs/: sing-box, the panel API (`acheron serve`), cloudflared, DNS tunnel
// servers and outbound helpers. Nuclear stop/start covers all of them except
// the panel API itself (killing it from inside its own request would strand
// the caller; restart it via install.sh / `acheron api services restart
// panel-api` from a shell instead — that path is supported here too).

use crate::dns;
use crate::helpers;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::{Inbound, State};
use crate::util;
use std::fs;
use std::path::PathBuf;

// ------------------------------------------------------------ pid / logs

pub fn pid_path(key: &str) -> PathBuf {
    util::home_dir().join("run").join(format!("{}.pid", key))
}
pub fn log_path(key: &str) -> PathBuf {
    util::home_dir().join("logs").join(format!("{}.log", key))
}
pub fn read_pid(key: &str) -> Option<i64> {
    helpers::read_pid(key)
}
pub fn is_running(key: &str) -> bool {
    helpers::is_running(key)
}

pub fn logs_tail_text(key: &str, lines: usize) -> String {
    helpers::tail_file(&log_path(key), lines)
}
pub fn logs_tail(key: &str, lines: usize) -> J {
    logs_json(key, lines)
}
pub fn tail_logs(key: &str, lines: usize) -> J {
    logs_json(key, lines)
}
pub fn logs_json(key: &str, lines: usize) -> J {
    let text = logs_tail_text(key, lines);
    obj(vec![
        ("ok", b(true)),
        ("service", s(key)),
        ("lines", n(lines as i64)),
        ("log", s(&text)),
        (
            "log_lines",
            arr(text.lines().map(|l| s(l)).collect()),
        ),
    ])
}

// --------------------------------------------------------------- sing-box

pub fn singbox_config_path() -> PathBuf {
    util::home_dir().join("etc").join("sing-box.json")
}

pub fn start_singbox() -> Result<J, String> {
    crate::state::load().validate()?;
    let bin = helpers::ensure_helper("sing-box")?;
    let cfg = singbox_config_path();
    if !cfg.is_file() {
        return Err(format!(
            "no sing-box config at {}; run `acheron api sync` first",
            cfg.display()
        ));
    }
    // Validate before (re)starting so a bad config never takes a working
    // core down silently.
    let check = std::process::Command::new(&bin)
        .args(["check", "-c"])
        .arg(&cfg)
        .output()
        .map_err(|e| format!("run sing-box check: {}", e))?;
    if !check.status.success() {
        return Err(format!(
            "sing-box check failed, not starting: {}",
            String::from_utf8_lossy(&check.stderr).trim()
        ));
    }
    let pid = helpers::spawn_detached(
        "singbox",
        &bin,
        &[
            "run".into(),
            "-c".into(),
            cfg.display().to_string(),
        ],
        &[],
    )?;
    Ok(obj(vec![
        ("ok", b(true)),
        ("service", s("singbox")),
        ("pid", n(pid)),
        ("running", b(helpers::pid_alive(pid))),
        ("config_verified", b(true)),
    ]))
}

pub fn stop_singbox() -> Result<J, String> {
    helpers::stop_key("singbox")
}

/// Reconcile the running sing-box with the config sync just wrote.
/// `before` is the config text from before the sync. A running core
/// with a changed config is restarted (otherwise it keeps serving
/// the old users/attachments: new variant paths 404 behind a
/// healthy front, CF and direct alike). A stopped core stays
/// stopped (nuclear-stop / manual stop is respected) unless the
/// wsfront is up and needs its loopback inbounds. `front_failed`
/// (front needed but not running) keeps the running core untouched:
/// it still owns the public WS port with the last working config.
pub fn reconcile_singbox(state: &State, before: &str, front_failed: bool) -> J {
    let running = helpers::is_running("singbox");
    let after = fs::read_to_string(singbox_config_path()).unwrap_or_default();
    let changed = after != before;
    let report = |action: &str, ok: bool, error: &str| {
        obj(vec![
            ("ok", b(ok)),
            ("service", s("singbox")),
            ("running", b(helpers::is_running("singbox"))),
            ("pid", n(read_pid("singbox").unwrap_or(0))),
            ("config_changed", b(changed)),
            ("action", s(action)),
            ("error", s(error)),
        ])
    };
    if front_failed {
        return report(
            "kept-last-working",
            false,
            "wsfront needed but not running; sing-box left on last working config",
        );
    }
    if running && changed {
        let _ = stop_singbox();
        return match start_singbox() {
            Ok(_) => report("restarted", true, ""),
            Err(e) => report("restart-failed", false, &e),
        };
    }
    if !running && crate::singbox::wsfront_needed(state) && helpers::is_running("wsfront") {
        return match start_singbox() {
            Ok(_) => report("started", true, ""),
            Err(e) => report("start-failed", false, &e),
        };
    }
    report(if running { "unchanged" } else { "stopped" }, true, "")
}

// --------------------------------------------------------------- wsfront
//
// Xray path-demux front for WS outbound variants (see singbox.rs).
// Owns the public WS port(s) when variants exist; sing-box WS
// inbounds move to loopback. Reconciled on every sync like MTProto.

pub fn wsfront_config_path() -> PathBuf {
    util::home_dir().join("etc").join("xray-wsfront.json")
}

pub fn wsfront_status(state: &State) -> J {
    let pid = read_pid("wsfront").unwrap_or(0);
    let plan = crate::singbox::front_plan(state);
    obj(vec![
        ("name", s("wsfront")),
        ("needed", b(crate::singbox::front_needed(state))),
        ("running", b(helpers::pid_alive(pid))),
        ("pid", n(pid)),
        (
            "fronts",
            arr(plan
                .iter()
                .map(|f| {
                    obj(vec![
                        ("inbound", s(&f.inbound_id)),
                        ("kind", s(&f.kind)),
                        ("variants", n(f.variants.len() as i64)),
                    ])
                })
                .collect()),
        ),
        (
            "xhttp_limitation",
            s("xhttp packet-up cannot traverse the exact-path front; direct links use mode=auto, CF twins mode=stream-up (CF xhttp untested live)"),
        ),
    ])
}

pub fn start_wsfront(state: &State) -> Result<J, String> {
    let Some(config) = crate::singbox::wsfront_config(state) else {
        return Ok(wsfront_status(state));
    };
    let text = config.pretty();
    let cfg_path = wsfront_config_path();
    let running = helpers::is_running("wsfront");
    let on_disk = fs::read_to_string(&cfg_path).unwrap_or_default();
    if running && on_disk == text {
        // Front healthy but its loopback sing-box died: revive it,
        // otherwise every variant (CF and direct) fails behind a
        // front that looks up. Config-change restarts are handled
        // by reconcile_singbox in the mutation path.
        if !helpers::is_running("singbox") {
            start_singbox()?;
        }
        return Ok(wsfront_status(state));
    }
    let bin = helpers::ensure_helper("xray").map_err(|e| {
        format!("wsfront: xray helper download failed (WS variants unavailable): {}", e)
    })?;
    let _ = util::ensure_dirs();
    if let Some(parent) = cfg_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&cfg_path, &text).map_err(|e| format!("write {}: {}", cfg_path.display(), e))?;
    let check = std::process::Command::new(&bin)
        .args(["run", "-test", "-c"])
        .arg(&cfg_path)
        .output()
        .map_err(|e| format!("run xray check: {}", e))?;
    if !check.status.success() {
        return Err(format!(
            "wsfront xray config check failed, not starting: {}{}",
            String::from_utf8_lossy(&check.stdout).trim(),
            String::from_utf8_lossy(&check.stderr).trim()
        ));
    }
    if running {
        let _ = helpers::stop_key("wsfront");
    }
    // Sing-box must reload its loopback WS config and free the public
    // WS port before the front can bind it (first transition).
    if helpers::is_running("singbox") {
        let _ = stop_singbox();
        start_singbox()?;
    }
    let pid = helpers::spawn_detached(
        "wsfront",
        &bin,
        &["run".into(), "-c".into(), cfg_path.display().to_string()],
        &[],
    )
    .map_err(|e| format!("wsfront: {}", e))?;
    let mut st = wsfront_status(state);
    if let J::Obj(pairs) = &mut st {
        pairs.push(("started_pid".into(), n(pid)));
    }
    Ok(st)
}

pub fn stop_wsfront() -> Result<J, String> {
    helpers::stop_key("wsfront")
}

/// Reconcile the front with state: needed => run (restart on config
/// change), not needed => stop and hand the public WS port back to
/// sing-box (restart it if it was running behind the front).
pub fn sync_wsfront(state: &State) -> J {
    if let Err(e) = state.validate() {
        return obj(vec![("ok", b(false)), ("error", s(&e))]);
    }
    if crate::singbox::wsfront_needed(state) {
        return match start_wsfront(state) {
            Ok(j) => j,
            Err(e) => obj(vec![
                ("ok", b(false)),
                ("service", s("wsfront")),
                ("error", s(&e)),
            ]),
        };
    }
    let was_running = helpers::is_running("wsfront");
    let stopped = stop_wsfront();
    if was_running && helpers::is_running("singbox") {
        // Sing-box was on loopback WS ports; reload public config.
        let _ = stop_singbox();
        if let Err(e) = start_singbox() {
            return obj(vec![
                ("ok", b(false)),
                ("service", s("wsfront")),
                ("error", s(&format!("sing-box restart after wsfront stop: {}", e))),
            ]);
        }
    }
    match stopped {
        Ok(_) => wsfront_status(state),
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("service", s("wsfront")),
            ("error", s(&e)),
        ]),
    }
}

// -------------------------------------------------------------- panel API

pub fn start_panel_api(state: &State) -> Result<J, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    let port = state.engine_port as i64;
    let mut args = vec!["serve".to_string()];
    if port > 0 {
        args.push("--port".into());
        args.push(port.to_string());
    }
    let pid = helpers::spawn_detached("panel-api", &exe, &args, &[])?;
    Ok(obj(vec![
        ("ok", b(true)),
        ("service", s("panel-api")),
        ("pid", n(pid)),
        ("port", n(port)),
        ("running", b(helpers::pid_alive(pid))),
    ]))
}

pub fn stop_panel_api() -> Result<J, String> {
    helpers::stop_key("panel-api")
}

// ------------------------------------------------------------ cloudflared

/// Parse the public quick-tunnel URL out of cloudflared's log.
pub fn cloudflared_url_from_log() -> String {
    let text = logs_tail_text("cloudflared", 200);
    for token in text.split(|c: char| c.is_whitespace() || c == '|' || c == '"') {
        let t = token.trim_matches(|c| c == '|' || c == '"' || c == '\'');
        if t.starts_with("https://") && t.contains(".trycloudflare.com") {
            return t.trim_end_matches('/').to_string();
        }
    }
    String::new()
}

/// Effective WS target: configured target_port, else first enabled WS
/// inbound's port (0 = none).
pub fn cloudflared_target_port(state: &State) -> i64 {
    if state.cloudflared.target_port > 0 {
        return state.cloudflared.target_port as i64;
    }
    state
        .inbounds
        .iter()
        .find(|i| i.enabled && i.has_path_variants())
        .map(|i| i.port as i64)
        .unwrap_or(0)
}

fn clean_hostname(h: &str) -> String {
    h.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Sync entry: if cloudflared is enabled, ensure the pinned binary
/// (upgrading a managed older build) and restart a running tunnel
/// that is still on the old binary. Disabled => status only, no
/// download. Failures are named in the result, never hidden.
pub fn sync_cloudflared(state: &State) -> J {
    if !state.cloudflared.enabled {
        return cloudflared_status(state);
    }
    match start_cloudflared(state) {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("service", s("cloudflared")),
            ("error", s(&e)),
        ]),
    }
}

pub fn start_cloudflared(state: &State) -> Result<J, String> {
    let cf = &state.cloudflared;
    if !cf.enabled {
        return Err("cloudflared is disabled in state; enable it first".into());
    }
    // Upgrade path: a running tunnel on an older-than-pin managed
    // binary is stopped, re-downloaded via ensure_helper (named log
    // lines in logs/cloudflared.log), then started on the new build.
    // ensure_helper is a no-op probe when already current.
    let was_running = helpers::is_running("cloudflared");
    if was_running {
        let before = helpers::find_helper("cloudflared")
            .and_then(|p| helpers::binary_version("cloudflared", &p));
        // Only the managed copy can be upgraded; if there is none, the
        // running tunnel came from PATH and ensure would just download
        // a second copy on every sync.
        if util::home_dir().join("bin").join("cloudflared").is_file() {
            let _ = helpers::ensure_helper("cloudflared");
        }
        let after = helpers::find_helper("cloudflared")
            .and_then(|p| helpers::binary_version("cloudflared", &p));
        if before.is_some() && after.is_some() && before != after {
            let _ = stop_cloudflared();
        }
    }
    // Already running (and current): report status; do NOT truncate
    // the log (that would lose the quick-tunnel URL) or spawn a
    // second tunnel.
    if helpers::is_running("cloudflared") {
        let mut st = cloudflared_status(state);
        if let J::Obj(pairs) = &mut st {
            pairs.push(("note".into(), s("already running")));
        }
        return Ok(st);
    }
    let bin = helpers::ensure_helper("cloudflared")
        .map_err(|e| format!("cloudflared helper unavailable: {}", e))?;
    let target = cloudflared_target_port(state);
    let (args, envs): (Vec<String>, Vec<(&str, &str)>) = match cf.mode.as_str() {
        "token" => {
            if cf.token.trim().is_empty() {
                return Err("cloudflared token mode needs a tunnel token".into());
            }
            // Token via environment, not argv (argv is world-readable in ps).
            (
                vec![
                    "tunnel".into(),
                    "--no-autoupdate".into(),
                    "run".into(),
                ],
                vec![("TUNNEL_TOKEN", cf.token.as_str())],
            )
        }
        _ => {
            // quick tunnel (default)
            if target <= 0 {
                return Err(
                    "cloudflared quick mode needs target_port or an enabled WS inbound".into(),
                );
            }
            (
                vec![
                    "tunnel".into(),
                    "--no-autoupdate".into(),
                    "--url".into(),
                    format!("http://127.0.0.1:{}", target),
                ],
                vec![],
            )
        }
    };
    // Truncate the log so a stale quick-tunnel URL is never reported as
    // new, but keep our own named lines (e.g. cloudflared upgrade).
    let _ = fs::create_dir_all(util::home_dir().join("logs"));
    let keep: Vec<String> = fs::read_to_string(log_path("cloudflared"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("acheron:"))
        .map(|l| l.to_string())
        .collect();
    let _ = fs::write(
        log_path("cloudflared"),
        if keep.is_empty() {
            String::new()
        } else {
            format!("{}\n", keep.join("\n"))
        },
    );
    let pid = helpers::spawn_detached("cloudflared", &bin, &args, &envs)?;
    // Quick tunnels print their URL a few seconds in; poll briefly.
    let mut url = String::new();
    if cf.mode != "token" {
        for _ in 0..20 {
            url = cloudflared_url_from_log();
            if !url.is_empty() || !helpers::pid_alive(pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    Ok(obj(vec![
        ("ok", b(true)),
        ("service", s("cloudflared")),
        ("mode", s(&cf.mode)),
        ("pid", n(pid)),
        ("running", b(helpers::pid_alive(pid))),
        ("url", s(&url)),
        (
            "hostname",
            s(&if !cf.hostname.trim().is_empty() {
                clean_hostname(&cf.hostname)
            } else {
                clean_hostname(&url)
            }),
        ),
        ("target_port", n(target)),
        (
            "note",
            s(if cf.mode != "token" && url.is_empty() {
                "quick-tunnel URL not in log yet; check cloudflared status/logs"
            } else {
                ""
            }),
        ),
    ]))
}

pub fn stop_cloudflared() -> Result<J, String> {
    helpers::stop_key("cloudflared")
}

pub fn restart_cloudflared(state: &State) -> Result<J, String> {
    let _ = stop_cloudflared();
    start_cloudflared(state)
}

pub fn cloudflared_status(state: &State) -> J {
    let cf = &state.cloudflared;
    let pid = read_pid("cloudflared").unwrap_or(0);
    let running = helpers::pid_alive(pid);
    let url = if running && cf.mode != "token" {
        cloudflared_url_from_log()
    } else {
        String::new()
    };
    // Effective public hostname for CF sub variants: configured hostname in
    // token mode, the trycloudflare host in quick mode.
    let hostname = if !cf.hostname.trim().is_empty() {
        clean_hostname(&cf.hostname)
    } else {
        clean_hostname(&url)
    };
    obj(vec![
        ("ok", b(true)),
        ("enabled", b(cf.enabled)),
        ("mode", s(if cf.mode.is_empty() { "quick" } else { &cf.mode })),
        ("running", b(running)),
        ("pid", n(pid)),
        ("hostname", s(&hostname)),
        ("url", s(&url)),
        ("target_port", n(cf.target_port as i64)),
        ("effective_target_port", n(cloudflared_target_port(state))),
        ("has_token", b(!cf.token.is_empty())),
        (
            "note",
            s(if cf.mode == "token" && hostname.is_empty() {
                "token mode without hostname: CF sub variants unavailable until hostname is set"
            } else {
                ""
            }),
        ),
        // Dashboard origin settings the tunnel hostname must use for
        // WS variants to connect (named/token tunnels are configured
        // in the Cloudflare dashboard, Acheron cannot set them):
        // service https://localhost:<ws-port>, No TLS Verify ON,
        // HTTP2 Origin OFF (the Xray front speaks ALPN http/1.1;
        // an h2-only origin handshake is rejected), HTTP Host
        // Header and Origin Server Name empty.
        (
            "origin_service",
            s(&format!(
                "https://localhost:{}",
                cloudflared_target_port(state)
            )),
        ),
        ("origin_no_tls_verify", b(true)),
        ("origin_http2", b(false)),
        (
            "helper_present",
            b(helpers::find_helper("cloudflared").is_some()),
        ),
        (
            "helper_version",
            s(helpers::find_helper("cloudflared")
                .and_then(|p| helpers::binary_version("cloudflared", &p))
                .unwrap_or_default()
                .as_str()),
        ),
        (
            "helper_pinned_version",
            s(helpers::helper_def("cloudflared")
                .map(|d| d.version)
                .unwrap_or("")),
        ),
    ])
}

/// Hostname to use for Cloudflare sub variants, if the tunnel is actually up.
pub fn cloudflared_hostname(state: &State) -> Option<String> {
    // Tunnel off/dead => no CF variant; direct links keep working.
    if !state.cloudflared.enabled {
        return None;
    }
    let st = cloudflared_status(state);
    if st.get_bool("running") {
        let h = st.get_str("hostname").to_string();
        if !h.is_empty() {
            return Some(h);
        }
    }
    None
}

pub fn set_cloudflared(
    state: &mut State,
    mode: &str,
    token: &str,
    hostname: &str,
    target_port: i64,
) -> Result<J, String> {
    if !matches!(mode, "quick" | "token") {
        return Err(format!("cloudflared mode must be quick|token, got '{}'", mode));
    }
    if mode == "token" && token.is_empty() && state.cloudflared.token.is_empty() {
        return Err("cloudflared token mode needs a token".into());
    }
    state.cloudflared.mode = mode.to_string();
    if !token.is_empty() {
        state.cloudflared.token = token.to_string();
    }
    state.cloudflared.hostname = clean_hostname(hostname);
    if target_port > 0 {
        state.cloudflared.target_port = target_port as _;
    }
    Ok(cloudflared_status(state))
}

pub fn cloudflared_enable(state: &mut State) -> Result<J, String> {
    state.cloudflared.enabled = true;
    start_cloudflared(state)
}

pub fn cloudflared_disable(state: &mut State) -> Result<J, String> {
    state.cloudflared.enabled = false;
    stop_cloudflared()
}


fn push_result(results: &mut Vec<J>, name: &str, r: Result<J, String>) {
    match r {
        Ok(j) => results.push(j),
        Err(e) => results.push(obj(vec![
            ("ok", b(false)),
            ("service", s(name)),
            ("error", s(&e)),
        ])),
    }
}


// --------------------------------------------------------------- mtproto
//
// MTProto inbounds run as mtg (9seconds/mtg) sidecars, one per inbound,
// excluded from sing-box. Key `mtproto-<id>`: log logs/mtproto-<id>.log,
// pid run/mtproto-<id>.pid, config etc/mtproto-<id>.toml (secret+bind-to).
// Fail closed: a helper download failure is a named error and the inbound
// simply does not run — there is no fallback path.

pub fn mtproto_key(inbound: &Inbound) -> String {
    format!("mtproto-{}", util::slug(&inbound.id))
}

fn mtproto_config_path(inbound: &Inbound) -> PathBuf {
    util::home_dir()
        .join("etc")
        .join(format!("{}.toml", mtproto_key(inbound)))
}

fn mtproto_config_text(inbound: &Inbound) -> String {
    format!(
        "secret = \"{}\"\nbind-to = \"0.0.0.0:{}\"\nprefer-ip = \"prefer-ipv4\"\n",
        inbound.mtproto_secret(),
        inbound.port
    )
}

pub fn mtproto_status(state: &State, inbound: &Inbound) -> J {
    let key = mtproto_key(inbound);
    let pid = read_pid(&key).unwrap_or(0);
    let host = if !state.settings.host.is_empty() {
        state.settings.host.clone()
    } else if !state.public_host.is_empty() {
        state.public_host.clone()
    } else {
        inbound.host.clone()
    };
    obj(vec![
        ("name", s(&key)),
        ("service", s(&key)),
        ("inbound", s(&inbound.id)),
        ("protocol", s("mtproto")),
        ("enabled", b(inbound.enabled)),
        ("running", b(helpers::pid_alive(pid))),
        ("pid", n(pid)),
        ("port", n(inbound.port as i64)),
        ("sni", s(&inbound.sni)),
        ("tg_link", s(&inbound.tg_link(&host))),
        ("mtproto_secret", s(&inbound.mtproto_secret())),
        ("helper_present", b(helpers::find_helper("mtg").is_some())),
        ("log", s(&log_path(&key).display().to_string())),
    ])
}

pub fn start_mtproto(state: &State, inbound: &Inbound) -> Result<J, String> {
    // Port collisions (another inbound, panel API, SSH) reject by name
    // before mtg is downloaded or started.
    state.validate()?;
    let key = mtproto_key(inbound);
    if inbound.mtproto_secret().is_empty() {
        return Err(format!(
            "mtproto inbound '{}' has no secret (sync generates one)",
            inbound.name
        ));
    }
    let cfg_text = mtproto_config_text(inbound);
    let cfg_path = mtproto_config_path(inbound);
    let running = helpers::is_running(&key);
    let on_disk = fs::read_to_string(&cfg_path).unwrap_or_default();
    if running && on_disk == cfg_text {
        return Ok(mtproto_status(state, inbound));
    }
    let bin = helpers::ensure_helper("mtg").map_err(|e| {
        format!(
            "mtproto inbound '{}': mtg helper download failed: {}",
            inbound.name, e
        )
    })?;
    let _ = util::ensure_dirs();
    if let Some(parent) = cfg_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&cfg_path, &cfg_text)
        .map_err(|e| format!("write {}: {}", cfg_path.display(), e))?;
    if running {
        // Port/secret/domain changed under a live process: restart it.
        let _ = helpers::stop_key(&key);
    }
    let pid = helpers::spawn_detached(
        &key,
        &bin,
        &["run".into(), cfg_path.display().to_string()],
        &[],
    )
    .map_err(|e| format!("mtproto inbound '{}': {}", inbound.name, e))?;
    let mut st = mtproto_status(state, inbound);
    if let J::Obj(pairs) = &mut st {
        pairs.push(("started_pid".into(), n(pid)));
    }
    Ok(st)
}

pub fn stop_mtproto(inbound: &Inbound) -> Result<J, String> {
    helpers::stop_key(&mtproto_key(inbound))
}

/// Reconcile all MTProto inbounds with state: enabled ones run (restarting
/// on config change), disabled ones stop. Per-inbound results; one failure
/// (e.g. mtg download) is reported by name and does not hide the rest.
pub fn sync_mtproto(state: &State) -> J {
    if let Err(e) = state.validate() {
        return obj(vec![
            ("ok", b(false)),
            ("error", s(&e)),
            ("mtproto", arr(vec![])),
        ]);
    }
    let mut results = Vec::new();
    let mut ok = true;
    for i in state.inbounds.iter().filter(|i| i.is_mtproto()) {
        let r = if i.enabled {
            start_mtproto(state, i)
        } else {
            stop_mtproto(i)
        };
        match r {
            Ok(j) => results.push(j),
            Err(e) => {
                ok = false;
                results.push(obj(vec![
                    ("ok", b(false)),
                    ("service", s(&mtproto_key(i))),
                    ("inbound", s(&i.id)),
                    ("error", s(&e)),
                ]));
            }
        }
    }
    obj(vec![
        ("ok", b(ok)),
        ("mtproto", arr(results)),
    ])
}

// --------------------------------------------------------- generic control

fn service_status_entry(key: &str) -> J {
    let pid = read_pid(key).unwrap_or(0);
    obj(vec![
        ("name", s(key)),
        ("running", b(helpers::pid_alive(pid))),
        ("pid", n(pid)),
    ])
}

pub fn services_status(state: &State) -> J {
    let mut list = vec![
        service_status_entry("singbox"),
        service_status_entry("panel-api"),
        service_status_entry("cloudflared"),
        wsfront_status(state),
    ];
    for t in &state.dns_tunnels {
        list.push(service_status_entry(&dns::key(t)));
    }
    for i in state.inbounds.iter().filter(|i| i.is_mtproto()) {
        list.push(mtproto_status(state, i));
    }
    let mut ok = true;
    for ob in &state.outbounds {
        if helpers::is_helper_kind(&ob.kind) {
            let entry = helpers::helper_instance_status(state, ob);
            if entry.get_bool("needed") && !entry.get_str("error").is_empty() {
                ok = false;
            }
            list.push(entry);
        }
    }
    let front = wsfront_status(state);
    if front.get_bool("needed") && !front.get_bool("running") {
        ok = false;
    }
    obj(vec![
        ("ok", b(ok)),
        ("services", arr(list)),
        ("cloudflared", cloudflared_status(state)),
        ("wsfront", wsfront_status(state)),
        (
            "mtproto",
            arr(state
                .inbounds
                .iter()
                .filter(|i| i.is_mtproto())
                .map(|i| mtproto_status(state, i))
                .collect()),
        ),
        ("dns", dns::status_all(state)),
        ("helpers", helpers::helper_status()),
        ("watchdog", crate::watchdog::status(state)),
    ])
}

pub fn status(state: &State) -> J {
    services_status(state)
}

/// Start a named service: singbox|panel-api|cloudflared|dns:<id>|helper:<outbound-id>
pub fn start_service(state: &State, name: &str) -> Result<J, String> {
    match name {
        "singbox" | "sing-box" => start_singbox(),
        "panel-api" | "api" | "panel" => start_panel_api(state),
        "cloudflared" => start_cloudflared(state),
        "wsfront" | "xhttpfront" | "front" => start_wsfront(state),
        "mtproto" => Ok(sync_mtproto(state)),
        _ => {
            if let Some(id) = name.strip_prefix("mtproto:") {
                let i = state
                    .inbounds
                    .iter()
                    .find(|i| i.is_mtproto() && (i.id == id || i.name == id))
                    .ok_or_else(|| format!("no mtproto inbound: {}", id))?;
                start_mtproto(state, i)
            } else if let Some(id) = name.strip_prefix("dns:") {
                let t = state
                    .dns_tunnels
                    .iter()
                    .find(|t| t.id == id || t.name == id)
                    .ok_or_else(|| format!("no dns tunnel: {}", id))?;
                dns::start_result(t)
            } else if let Some(id) = name.strip_prefix("helper:") {
                let ob = state
                    .outbounds
                    .iter()
                    .find(|o| o.id == id || o.name == id)
                    .ok_or_else(|| format!("no outbound: {}", id))?;
                helpers::start_helper_result(state, ob)
            } else {
                Err(format!(
                    "unknown service '{}' (singbox|panel-api|cloudflared|wsfront|xhttpfront|mtproto[:<id>]|dns:<id>|helper:<outbound-id>)",
                    name
                ))
            }
        }
    }
}

pub fn stop_service(state: &State, name: &str) -> Result<J, String> {
    match name {
        "singbox" | "sing-box" => stop_singbox(),
        "panel-api" | "api" | "panel" => stop_panel_api(),
        "cloudflared" => stop_cloudflared(),
        "wsfront" | "xhttpfront" | "front" => stop_wsfront(),
        "mtproto" => {
            let mut results = Vec::new();
            for i in state.inbounds.iter().filter(|i| i.is_mtproto()) {
                push_result(&mut results, &mtproto_key(i), stop_mtproto(i));
            }
            Ok(obj(vec![("ok", b(true)), ("results", arr(results))]))
        }
        _ => {
            if let Some(id) = name.strip_prefix("mtproto:") {
                let i = state
                    .inbounds
                    .iter()
                    .find(|i| i.is_mtproto() && (i.id == id || i.name == id))
                    .ok_or_else(|| format!("no mtproto inbound: {}", id))?;
                stop_mtproto(i)
            } else if let Some(id) = name.strip_prefix("dns:") {
                let t = state
                    .dns_tunnels
                    .iter()
                    .find(|t| t.id == id || t.name == id)
                    .ok_or_else(|| format!("no dns tunnel: {}", id))?;
                dns::stop_result(t)
            } else if let Some(id) = name.strip_prefix("helper:") {
                let ob = state
                    .outbounds
                    .iter()
                    .find(|o| o.id == id || o.name == id)
                    .ok_or_else(|| format!("no outbound: {}", id))?;
                helpers::stop_helper_result(ob)
            } else {
                Err(format!("unknown service '{}'", name))
            }
        }
    }
}

pub fn restart_service(state: &State, name: &str) -> Result<J, String> {
    let _ = stop_service(state, name);
    start_service(state, name)
}

// Aliases
pub fn start(state: &State, name: &str) -> Result<J, String> {
    start_service(state, name)
}
pub fn stop(state: &State, name: &str) -> Result<J, String> {
    stop_service(state, name)
}
pub fn restart(state: &State, name: &str) -> Result<J, String> {
    restart_service(state, name)
}

/// Stop everything except the panel API (see module note).
pub fn nuclear_stop(state: &State) -> J {
    let mut results = Vec::new();
    push_result(&mut results, "cloudflared", stop_cloudflared());
    for i in state.inbounds.iter().filter(|i| i.is_mtproto()) {
        push_result(&mut results, &mtproto_key(i), stop_mtproto(i));
    }
    results.push(dns::stop_all(state));
    for ob in &state.outbounds {
        if helpers::is_helper_kind(&ob.kind) {
            push_result(&mut results, &ob.id.clone(), helpers::stop_helper_result(ob));
        }
    }
    push_result(&mut results, "wsfront", stop_wsfront());
    push_result(&mut results, "singbox", stop_singbox());
    obj(vec![
        ("ok", b(true)),
        ("action", s("nuclear_stop")),
        ("note", s("panel-api left running so the caller keeps control")),
        ("results", arr(results)),
    ])
}

/// Start sing-box, enabled DNS tunnels, enabled helper outbounds and
/// cloudflared (if enabled), in dependency order. Failures are reported
/// per-service; one failure does not hide the rest.
pub fn nuclear_start(state: &State) -> J {
    let mut results = Vec::new();
    push_result(&mut results, "singbox", start_singbox());
    results.push(sync_wsfront(state));
    for ob in &state.outbounds {
        if ob.enabled && helpers::is_helper_kind(&ob.kind) {
            push_result(&mut results, &ob.id.clone(), helpers::start_helper_result(state, ob));
        }
    }
    results.push(dns::start_all_enabled(state));
    results.push(sync_mtproto(state));
    if state.cloudflared.enabled {
        push_result(&mut results, "cloudflared", start_cloudflared(state));
    }
    obj(vec![
        ("ok", b(true)),
        ("action", s("nuclear_start")),
        ("results", arr(results)),
    ])
}

pub fn check_idle(state: &State) -> J {
    helpers::check_idle(state)
}

// ------------------------------------------------------------- self update

fn update_env_path() -> PathBuf {
    util::home_dir().join("etc").join("update.env")
}

pub const DEFAULT_INSTALL_URL: &str =
    "https://raw.githubusercontent.com/Void-II/acheron-/main/install.sh";
pub const DEFAULT_RELEASE_URL: &str =
    "https://github.com/Void-II/acheron-/releases/latest/download/acheron-linux-x86_64";

fn env_or_default(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => default.to_string(),
    }
}

pub fn install_url() -> String {
    env_or_default("ACH_INSTALL_URL", DEFAULT_INSTALL_URL)
}
pub fn release_url() -> String {
    env_or_default("ACH_RELEASE_URL", DEFAULT_RELEASE_URL)
}

/// "0.2.1" -> (0,2,0); leading v and suffixes tolerated.
pub fn version_tuple(v: &str) -> (i64, i64, i64) {
    let v = v.trim().trim_start_matches('v');
    let mut parts = v.split(|c: char| c == '.' || c == '-' || c == '+');
    let mut next = || {
        parts
            .next()
            .and_then(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<i64>().ok())
            .unwrap_or(0)
    };
    (next(), next(), next())
}

fn sh_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

fn saved_env(state: Option<&State>) -> String {
    let home = util::home_dir().display().to_string();
    let port = state
        .map(|st| st.engine_port as i64)
        .filter(|p| *p > 0)
        .or_else(|| std::env::var("ACH_PORT").ok().and_then(|v| v.parse().ok()))
        .unwrap_or(12080);
    let host = std::env::var("ACH_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let sandbox = std::env::var("ACH_SANDBOX").unwrap_or_else(|_| {
        if state.map(|st| st.sandbox).unwrap_or(false) {
            "1".into()
        } else {
            "0".into()
        }
    });
    format!(
        "ACH_HOME={}\nACH_PORT={}\nACH_HOST={}\nACH_SANDBOX={}\nACH_INSTALL_URL={}\nACH_RELEASE_URL={}\n",
        sh_quote(&home),
        port,
        sh_quote(&host),
        sh_quote(&sandbox),
        sh_quote(&install_url()),
        sh_quote(&release_url())
    )
}

/// Check for an update against the default GitHub release (env overrides:
/// ACH_LATEST_VERSION, ACH_VERSION_URL). Honest error if unreachable.
pub fn update_check() -> J {
    let current = env!("CARGO_PKG_VERSION");
    let latest = if let Ok(v) = std::env::var("ACH_LATEST_VERSION") {
        if v.trim().is_empty() {
            String::new()
        } else {
            v.trim().to_string()
        }
    } else {
        String::new()
    };
    let latest = if !latest.is_empty() {
        latest
    } else if let Ok(url) = std::env::var("ACH_VERSION_URL") {
        if url.trim().is_empty() {
            String::new()
        } else {
            match std::process::Command::new("curl")
                .args(["-fsSL", "--max-time", "15", url.trim()])
                .output()
            {
                Ok(out) if out.status.success() => {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                }
                Ok(out) => {
                    return obj(vec![
                        ("ok", b(false)),
                        ("current", s(current)),
                        (
                            "error",
                            s(&format!(
                                "version check fetch failed (curl exit {})",
                                out.status.code().unwrap_or(-1)
                            )),
                        ),
                    ])
                }
                Err(e) => {
                    return obj(vec![
                        ("ok", b(false)),
                        ("current", s(current)),
                        ("error", s(&format!("cannot run curl: {}", e))),
                    ])
                }
            }
        }
    } else {
        String::new()
    };
    let latest = if !latest.is_empty() {
        latest
    } else {
        // Default source: follow releases/latest to its tag.
        match std::process::Command::new("curl")
            .args([
                "-fsSLI",
                "--max-time",
                "15",
                "-o",
                "/dev/null",
                "-w",
                "%{url_effective}",
                "https://github.com/Void-II/acheron-/releases/latest",
            ])
            .output()
        {
            Ok(out) if out.status.success() => {
                let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
                url.rsplit("/tag/").next().unwrap_or("").trim().to_string()
            }
            Ok(out) => {
                return obj(vec![
                    ("ok", b(false)),
                    ("current", s(current)),
                    ("install_url", s(&install_url())),
                    ("release_url", s(&release_url())),
                    (
                        "error",
                        s(&format!(
                            "version check fetch failed (curl exit {}); no release published yet?",
                            out.status.code().unwrap_or(-1)
                        )),
                    ),
                ])
            }
            Err(e) => {
                return obj(vec![
                    ("ok", b(false)),
                    ("current", s(current)),
                    ("error", s(&format!("cannot run curl: {}", e))),
                ])
            }
        }
    };
    let latest_norm = latest.trim().trim_start_matches('v').to_string();
    obj(vec![
        ("ok", b(true)),
        ("current", s(current)),
        ("latest", s(&latest_norm)),
        (
            "update_available",
            b(version_tuple(&latest_norm) > version_tuple(current)),
        ),
        ("install_url", s(&install_url())),
        ("release_url", s(&release_url())),
    ])
}

pub fn check_update() -> J {
    update_check()
}

/// Detached self-update with zero setup: defaults to the public install.sh
/// + latest release asset (ACH_INSTALL_URL / ACH_RELEASE_URL override).
/// Refuses a second concurrent run (lockfile + live pid check). The
/// installer verifies the asset version before swapping and the running
/// version after, and reports honestly if the asset is not newer.
pub fn self_update() -> J {
    match self_update_with_state(None, false) {
        Ok(j) => j,
        Err(e) => obj(vec![("ok", b(false)), ("error", s(&e))]),
    }
}

pub fn self_update_state(state: &State) -> J {
    self_update_state_force(state, false)
}

pub fn self_update_state_force(state: &State, force: bool) -> J {
    match self_update_with_state(Some(state), force) {
        Ok(j) => j,
        Err(e) => obj(vec![("ok", b(false)), ("error", s(&e))]),
    }
}

fn update_lock_path() -> PathBuf {
    util::home_dir().join("run").join("update.lock")
}

fn self_update_with_state(state: Option<&State>, force: bool) -> Result<J, String> {
    let _ = util::ensure_dirs();
    // Refuse concurrent updates.
    if let Some(pid) = read_pid("update") {
        if helpers::pid_alive(pid) {
            return Err(format!(
                "update already running (pid {}); watch logs/update.log",
                pid
            ));
        }
    }
    let lock = update_lock_path();
    if let Ok(text) = fs::read_to_string(&lock) {
        if let Ok(pid) = text.trim().parse::<i64>() {
            if helpers::pid_alive(pid) {
                return Err(format!(
                    "update already running (pid {}); watch logs/update.log",
                    pid
                ));
            }
        }
        let _ = fs::remove_file(&lock); // stale lock
    }
    // Claim the lock; the detached script removes it on exit.
    fs::write(&lock, format!("{}\n", std::process::id()))
        .map_err(|e| format!("write {}: {}", lock.display(), e))?;

    let env_text = saved_env(state);
    let env_path = update_env_path();
    if let Some(parent) = env_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(&env_path, &env_text) {
        let _ = fs::remove_file(&lock);
        return Err(format!("write {}: {}", env_path.display(), e));
    }

    let script = format!(
        "trap 'rm -f {}' EXIT; set -a; . {}; set +a; \
         export ACH_INSTALL_URL={} ACH_RELEASE_URL={} ACH_FORCE_UPDATE={}; \
         curl -fsSL {} | sh",
        sh_quote(&lock.display().to_string()),
        sh_quote(&env_path.display().to_string()),
        sh_quote(&install_url()),
        sh_quote(&release_url()),
        if force { "1" } else { "0" },
        sh_quote(&install_url())
    );
    let sh = PathBuf::from("/bin/sh");
    let pid = match helpers::spawn_detached("update", &sh, &["-c".into(), script], &[]) {
        Ok(pid) => pid,
        Err(e) => {
            let _ = fs::remove_file(&lock);
            return Err(e);
        }
    };
    let _ = fs::write(&lock, format!("{}\n", pid));
    Ok(obj(vec![
        ("ok", b(true)),
        ("action", s("self_update")),
        ("pid", n(pid)),
        ("current", s(env!("CARGO_PKG_VERSION"))),
        ("install_url", s(&install_url())),
        ("release_url", s(&release_url())),
        ("force", b(force)),
        ("log", s(&log_path("update").display().to_string())),
        ("env_file", s(&env_path.display().to_string())),
        (
            "note",
            s("installer runs detached, verifies asset+running version, restarts panel-api; state in ACH_HOME is preserved"),
        ),
    ]))
}

/// CLI entry: merge a partial JSON payload into state.cloudflared.
/// Recognised keys: enabled, mode, token, hostname, target_port.
pub fn cloudflared_set(state: &mut State, payload: &J) -> Result<J, String> {
    if let Some(v) = payload.get("mode") {
        let mode = v.as_str();
        if !mode.is_empty() {
            if !matches!(mode, "quick" | "token") {
                return Err(format!("cloudflared mode must be quick|token, got '{}'", mode));
            }
            state.cloudflared.mode = mode.to_string();
        }
    }
    if let Some(v) = payload.get("token") {
        // Empty string clears only when explicitly present as "" with
        // clear_token; otherwise an omitted/blank field keeps the old token.
        if !v.as_str().is_empty() {
            state.cloudflared.token = v.as_str().to_string();
        } else if payload.get_bool("clear_token") {
            state.cloudflared.token = String::new();
        }
    }
    if let Some(v) = payload.get("hostname") {
        state.cloudflared.hostname = clean_hostname(v.as_str());
    }
    if let Some(v) = payload.get("target_port") {
        let p = v.as_i64();
        if !(0..=65535).contains(&p) {
            return Err(format!("cloudflared target_port out of range: {}", p));
        }
        state.cloudflared.target_port = p as _;
    }
    if let Some(v) = payload.get("enabled") {
        state.cloudflared.enabled = v.as_bool();
    }
    if state.cloudflared.mode == "token" && state.cloudflared.token.is_empty() {
        return Err("cloudflared token mode needs a token".into());
    }
    Ok(cloudflared_status(state))
}

/// CLI entry: enable|disable|restart (state.cloudflared.enabled is already
/// persisted by the caller for enable/disable).
pub fn cloudflared_action(state: &State, action: &str) -> J {
    let r = match action {
        "enable" | "start" => start_cloudflared(state),
        "disable" | "stop" => stop_cloudflared(),
        "restart" => restart_cloudflared(state),
        other => Err(format!("unknown cloudflared action: {}", other)),
    };
    match r {
        Ok(j) => j,
        Err(e) => obj(vec![
            ("ok", b(false)),
            ("service", s("cloudflared")),
            ("error", s(&e)),
        ]),
    }
}

/// CLI entry: services start|stop|restart <name>, nuclear-stop/start.
/// Names: singbox|panel-api|cloudflared|helpers|dns|all|dns:<id>|helper:<id>
pub fn action(state: &State, name: &str, act: &str) -> J {
    let err_j = |e: String| {
        obj(vec![
            ("ok", b(false)),
            ("service", s(name)),
            ("action", s(act)),
            ("error", s(&e)),
        ])
    };
    match (name, act) {
        ("all", "nuclear-stop") => nuclear_stop(state),
        ("all", "nuclear-start") => nuclear_start(state),
        (_, "nuclear-stop") => nuclear_stop(state),
        (_, "nuclear-start") => nuclear_start(state),
        ("helpers", "start") | ("helpers", "restart") => {
            let mut results = Vec::new();
            for ob in &state.outbounds {
                if ob.enabled && helpers::is_helper_kind(&ob.kind) {
                    if act == "restart" {
                        let _ = helpers::stop_helper_result(ob);
                    }
                    push_result(&mut results, &ob.id.clone(), helpers::start_helper_result(state, ob));
                }
            }
            obj(vec![("ok", b(true)), ("results", arr(results))])
        }
        ("helpers", "stop") => {
            let mut results = Vec::new();
            for ob in &state.outbounds {
                if helpers::is_helper_kind(&ob.kind) {
                    push_result(&mut results, &ob.id.clone(), helpers::stop_helper_result(ob));
                }
            }
            obj(vec![("ok", b(true)), ("results", arr(results))])
        }
        ("mtproto", "start") | ("mtproto", "restart") => sync_mtproto(state),
        ("mtproto", "stop") => stop_service(state, "mtproto").unwrap_or_else(err_j),
        ("dns", "start") | ("dns", "restart") => dns::start_all_enabled(state),
        ("dns", "stop") => dns::stop_all(state),
        ("all", "start") => nuclear_start(state),
        ("all", "stop") => nuclear_stop(state),
        ("all", "restart") => {
            let _ = nuclear_stop(state);
            nuclear_start(state)
        }
        (_, "start") => start_service(state, name).unwrap_or_else(err_j),
        (_, "stop") => stop_service(state, name).unwrap_or_else(err_j),
        (_, "restart") => restart_service(state, name).unwrap_or_else(err_j),
        _ => err_j(format!("unknown services action: {} {}", act, name)),
    }
}
