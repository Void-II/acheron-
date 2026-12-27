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
use crate::model::State;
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

pub fn start_cloudflared(state: &State) -> Result<J, String> {
    let cf = &state.cloudflared;
    if !cf.enabled {
        return Err("cloudflared is disabled in state; enable it first".into());
    }
    let bin = helpers::ensure_helper("cloudflared")?;
    let target = cf.target_port as i64;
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
                return Err("cloudflared quick mode needs target_port (local WS inbound port)".into());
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
    // Truncate the log so a stale quick-tunnel URL is never reported as new.
    let _ = fs::create_dir_all(util::home_dir().join("logs"));
    let _ = fs::write(log_path("cloudflared"), "");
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
        ("hostname", s(&cf.hostname)),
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
    let hostname = if !cf.hostname.is_empty() {
        cf.hostname.clone()
    } else {
        url.trim_start_matches("https://").to_string()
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
        ("has_token", b(!cf.token.is_empty())),
        (
            "helper_present",
            b(helpers::find_helper("cloudflared").is_some()),
        ),
    ])
}

/// Hostname to use for Cloudflare sub variants, if the tunnel is actually up.
pub fn cloudflared_hostname(state: &State) -> Option<String> {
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
    state.cloudflared.hostname = hostname.to_string();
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
    ];
    for t in &state.dns_tunnels {
        list.push(service_status_entry(&dns::key(t)));
    }
    for ob in &state.outbounds {
        if helpers::is_helper_kind(&ob.kind) {
            list.push(helpers::helper_instance_status(state, ob));
        }
    }
    obj(vec![
        ("ok", b(true)),
        ("services", arr(list)),
        ("cloudflared", cloudflared_status(state)),
        ("dns", dns::status_all(state)),
        ("helpers", helpers::helper_status()),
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
        _ => {
            if let Some(id) = name.strip_prefix("dns:") {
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
                    "unknown service '{}' (singbox|panel-api|cloudflared|dns:<id>|helper:<outbound-id>)",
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
        _ => {
            if let Some(id) = name.strip_prefix("dns:") {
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
    results.push(dns::stop_all(state));
    for ob in &state.outbounds {
        if helpers::is_helper_kind(&ob.kind) {
            push_result(&mut results, &ob.id.clone(), helpers::stop_helper_result(ob));
        }
    }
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
    for ob in &state.outbounds {
        if ob.enabled && helpers::is_helper_kind(&ob.kind) {
            push_result(&mut results, &ob.id.clone(), helpers::start_helper_result(state, ob));
        }
    }
    results.push(dns::start_all_enabled(state));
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
        "ACH_HOME={}\nACH_PORT={}\nACH_HOST={}\nACH_SANDBOX={}\n",
        home, port, host, sandbox
    )
}

/// Check for an update. Honest: without ACH_VERSION_URL (a URL returning the
/// latest version string) or ACH_LATEST_VERSION there is nothing to compare
/// against, and we say so instead of claiming "up to date".
pub fn update_check() -> J {
    let current = env!("CARGO_PKG_VERSION");
    let latest = if let Ok(v) = std::env::var("ACH_LATEST_VERSION") {
        v.trim().to_string()
    } else if let Ok(url) = std::env::var("ACH_VERSION_URL") {
        match std::process::Command::new("curl")
            .args(["-fsSL", "--max-time", "15", &url])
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
    } else {
        return obj(vec![
            ("ok", b(false)),
            ("current", s(current)),
            ("update_available", b(false)),
            (
                "error",
                s("no update source configured: set ACH_VERSION_URL or ACH_LATEST_VERSION"),
            ),
        ]);
    };
    let latest_norm = latest.trim_start_matches('v');
    obj(vec![
        ("ok", b(true)),
        ("current", s(current)),
        ("latest", s(latest_norm)),
        ("update_available", b(latest_norm != current)),
    ])
}

pub fn check_update() -> J {
    update_check()
}

/// Detached self-update: re-run the installer (curl | sh) with the saved
/// environment, logging to logs/update.log. State in $ACH_HOME is preserved
/// by install.sh. Requires ACH_INSTALL_URL (installer script URL) or
/// ACH_RELEASE_URL (release binary/tarball the installer will fetch).
pub fn self_update() -> J {
    match self_update_with_state(None) {
        Ok(j) => j,
        Err(e) => obj(vec![("ok", b(false)), ("error", s(&e))]),
    }
}

pub fn self_update_state(state: &State) -> J {
    match self_update_with_state(Some(state)) {
        Ok(j) => j,
        Err(e) => obj(vec![("ok", b(false)), ("error", s(&e))]),
    }
}

fn self_update_with_state(state: Option<&State>) -> Result<J, String> {
    let install_url = std::env::var("ACH_INSTALL_URL").unwrap_or_default();
    let release_url = std::env::var("ACH_RELEASE_URL").unwrap_or_default();
    if install_url.is_empty() && release_url.is_empty() {
        return Err(
            "self-update needs ACH_INSTALL_URL (install.sh URL) or ACH_RELEASE_URL \
             (release asset URL); neither is set — refusing to guess a download source"
                .into(),
        );
    }
    let _ = util::ensure_dirs();
    let env_text = saved_env(state);
    let env_path = update_env_path();
    if let Some(parent) = env_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&env_path, &env_text).map_err(|e| format!("write {}: {}", env_path.display(), e))?;

    // The installer replaces bin/acheron and restarts panel-api; run it
    // detached so it survives killing our own process.
    let script = if !install_url.is_empty() {
        format!(
            "set -a; . {}; set +a; export ACH_RELEASE_URL='{}'; curl -fsSL '{}' | sh",
            env_path.display(),
            release_url.replace('\'', ""),
            install_url.replace('\'', "")
        )
    } else {
        // Release-only: installer must already exist locally next to state.
        let local = util::home_dir().join("install.sh");
        if !local.is_file() {
            return Err(format!(
                "ACH_RELEASE_URL is set but no local installer at {} and no ACH_INSTALL_URL",
                local.display()
            ));
        }
        format!(
            "set -a; . {}; set +a; export ACH_RELEASE_URL='{}'; sh {}",
            env_path.display(),
            release_url.replace('\'', ""),
            local.display()
        )
    };
    let sh = PathBuf::from("/bin/sh");
    let pid = helpers::spawn_detached("update", &sh, &["-c".into(), script], &[])?;
    Ok(obj(vec![
        ("ok", b(true)),
        ("action", s("self_update")),
        ("pid", n(pid)),
        ("log", s(&log_path("update").display().to_string())),
        ("env_file", s(&env_path.display().to_string())),
        (
            "note",
            s("installer runs detached and restarts panel-api; state in ACH_HOME is preserved"),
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
        state.cloudflared.hostname = v.as_str().to_string();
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
