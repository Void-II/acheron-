//! Watchdog (0.3.0): restart dead sidecars from the serve loop.
//!
//! Desired state is the pidfile: every start path writes
//! run/<key>.pid, every deliberate stop removes it. A pidfile whose
//! pid is dead = crashed/killed service that should be running; no
//! pidfile = deliberately stopped, never resurrected (nuclear-stop
//! and manual stops are respected). State gates apply on top
//! (cloudflared only when enabled, MTProto/DNS only when their
//! inbound/tunnel is enabled, helpers only when attached).
//!
//! Restarts back off exponentially (base ACH_WATCHDOG_BACKOFF_SECS,
//! default 5s; 5/10/20/40/60 cap) and give up after 10 consecutive
//! failures until the service is seen running again or manually
//! started (pid change resets) — no restart loops. State lives in
//! run/watchdog.json, events append to logs/watchdog.log, and the
//! status object is embedded in `status` / `services status`.
//!
//! Each tick also polls usage counters and, when the active-user
//! set changed since the last tick (expiry or traffic limit
//! crossed), re-syncs so the user drops out of the live configs.

use crate::dns;
use crate::helpers;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::State;
use crate::services;
use crate::util;
use std::path::PathBuf;

const MAX_CONSECUTIVE_FAILURES: i64 = 10;
const BACKOFF_CAP_SECS: i64 = 60;
const HEALTHY_RESET_SECS: i64 = 60;

fn state_path() -> PathBuf {
    util::home_dir().join("run").join("watchdog.json")
}
fn log_path() -> PathBuf {
    util::home_dir().join("logs").join("watchdog.log")
}

fn backoff_base() -> i64 {
    std::env::var("ACH_WATCHDOG_BACKOFF_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(5)
}

pub fn tick_secs() -> u64 {
    std::env::var("ACH_WATCHDOG_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(5)
}

fn load_state() -> J {
    let text = std::fs::read_to_string(state_path()).unwrap_or_default();
    J::parse(&text).unwrap_or_else(|_| obj(vec![("services", obj(vec![]))]))
}

fn save_state(j: &J) {
    let _ = util::ensure_dirs();
    let _ = util::write_atomic(&state_path(), &j.pretty());
}

fn log_line(line: &str) {
    let _ = util::ensure_dirs();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
    {
        use std::io::Write;
        let _ = writeln!(f, "[{}] {}", util::now_unix(), line);
    }
}

struct Desired {
    key: String,
    label: String,
}

/// Services that should be running: pidfile present (started at
/// some point, not deliberately stopped) + state gate passes.
fn desired_services(state: &State) -> Vec<Desired> {
    let mut out = Vec::new();
    let mut push = |key: String, label: String, gate: bool| {
        if gate && helpers::read_pid(&key).is_some() {
            out.push(Desired { key, label });
        }
    };
    push("singbox".into(), "singbox".into(), true);
    push(
        "wsfront".into(),
        "wsfront (WS/XHTTP front)".into(),
        crate::singbox::front_needed(state),
    );
    push(
        "cloudflared".into(),
        "cloudflared".into(),
        state.cloudflared.enabled,
    );
    for i in state.inbounds.iter().filter(|i| i.is_mtproto()) {
        push(
            services::mtproto_key(i),
            format!("mtproto:{}", i.id),
            i.enabled,
        );
    }
    for d in &state.dns_tunnels {
        push(dns::key(d), format!("dns:{}", d.id), d.enabled);
    }
    for ob in helpers::attached_helper_outbounds(state) {
        push(
            helpers::instance_key(&ob),
            format!("helper:{}", ob.id),
            true,
        );
    }
    out
}

fn restart_one(state: &State, key: &str) -> Result<J, String> {
    match key {
        "singbox" => services::start_singbox(),
        "wsfront" => {
            let j = services::sync_wsfront(state);
            if j.get_bool("running") || j.get_bool("ok") {
                Ok(j)
            } else {
                Err(j.get_str("error").to_string())
            }
        }
        "cloudflared" => services::start_cloudflared(state),
        _ => {
            if let Some(i) = state
                .inbounds
                .iter()
                .find(|i| i.is_mtproto() && services::mtproto_key(i) == key)
            {
                services::start_mtproto(state, i)
            } else if let Some(d) = state.dns_tunnels.iter().find(|d| dns::key(d) == key) {
                dns::start_result(d)
            } else if let Some(ob) = state
                .outbounds
                .iter()
                .find(|o| helpers::instance_key(o) == key)
            {
                helpers::start_helper_result(state, ob)
            } else {
                Err(format!("watchdog: unknown service key {}", key))
            }
        }
    }
}

/// One watchdog pass. Returns the report object (also `watchdog
/// tick` API result). Safe to call from CLI and the serve loop.
pub fn tick() -> J {
    let mut state = crate::state::load();
    let now = util::now_unix();
    let mut wd = load_state();
    if wd.get("services").is_none() {
        wd.set("services", obj(vec![]));
    }
    let mut services_obj = wd.get("services").cloned().unwrap_or(obj(vec![]));
    let mut events: Vec<J> = Vec::new();

    for desired in desired_services(&state) {
        let key = &desired.key;
        let pid = helpers::read_pid(key).unwrap_or(0);
        let running = helpers::pid_alive(pid);
        let mut entry = services_obj
            .get(key)
            .cloned()
            .unwrap_or_else(|| obj(vec![]));
        let last_pid = entry.get_i64("pid");
        if running {
            // Healthy: reset failure streak once it has stayed up,
            // or immediately if this is a fresh (manual) start.
            let since = entry.get_i64("running_since");
            if last_pid != pid || since == 0 {
                entry.set("running_since", n(now));
                entry.set("consecutive_failures", n(0));
                entry.set("exhausted", b(false));
            } else if now - since >= HEALTHY_RESET_SECS {
                entry.set("consecutive_failures", n(0));
                entry.set("exhausted", b(false));
            }
            entry.set("pid", n(pid));
            entry.set("running", b(true));
            entry.set("last_seen_running", n(now));
            services_obj.set(key, entry);
            continue;
        }
        // Dead but desired.
        entry.set("running", b(false));
        entry.set("running_since", n(0));
        if last_pid != pid && entry.get_i64("restarts") > 0 && pid != 0 {
            // Pid changed under us (manual start then died): fresh streak.
            entry.set("consecutive_failures", n(0));
            entry.set("exhausted", b(false));
            entry.set("next_retry_at", n(0));
        }
        entry.set("pid", n(pid));
        let failures = entry.get_i64("consecutive_failures");
        let next_retry = entry.get_i64("next_retry_at");
        if entry.get_bool("exhausted") || failures >= MAX_CONSECUTIVE_FAILURES {
            entry.set("exhausted", b(true));
            services_obj.set(key, entry);
            events.push(obj(vec![
                ("service", s(key)),
                ("action", s("exhausted")),
                (
                    "error",
                    s("restart budget exhausted; manual start resets the watchdog"),
                ),
            ]));
            continue;
        }
        if now < next_retry {
            services_obj.set(key, entry);
            events.push(obj(vec![
                ("service", s(key)),
                ("action", s("backoff")),
                ("next_retry_at", n(next_retry)),
            ]));
            continue;
        }
        log_line(&format!(
            "watchdog: {} ({}) dead (pid {}), restarting (attempt {})",
            desired.label,
            key,
            pid,
            failures + 1
        ));
        let result = restart_one(&state, key);
        let new_pid = helpers::read_pid(key).unwrap_or(0);
        let ok = result.is_ok() && helpers::pid_alive(new_pid);
        entry.set("restarts", n(entry.get_i64("restarts") + 1));
        entry.set("last_restart_at", n(now));
        if ok {
            entry.set("pid", n(new_pid));
            entry.set("running", b(true));
            entry.set("running_since", n(now));
            entry.set("last_error", s(""));
            // Keep the failure streak until proven healthy, so a
            // crash-looping service still backs off.
            entry.set("consecutive_failures", n(failures + 1));
            let delay = (backoff_base() << failures.min(4)).min(BACKOFF_CAP_SECS);
            entry.set("next_retry_at", n(now + delay));
            log_line(&format!(
                "watchdog: {} restarted (pid {})",
                desired.label, new_pid
            ));
            events.push(obj(vec![
                ("service", s(key)),
                ("action", s("restarted")),
                ("pid", n(new_pid)),
            ]));
        } else {
            let err = match &result {
                Ok(_) => "restart reported ok but process not alive".to_string(),
                Err(e) => e.clone(),
            };
            let delay = (backoff_base() << failures.min(4)).min(BACKOFF_CAP_SECS);
            entry.set("consecutive_failures", n(failures + 1));
            entry.set("next_retry_at", n(now + delay));
            entry.set("last_error", s(&err));
            if failures + 1 >= MAX_CONSECUTIVE_FAILURES {
                entry.set("exhausted", b(true));
            }
            log_line(&format!(
                "watchdog: {} restart failed: {} (next retry in {}s)",
                desired.label, err, delay
            ));
            events.push(obj(vec![
                ("service", s(key)),
                ("action", s("restart-failed")),
                ("error", s(&err)),
                ("next_retry_at", n(now + delay)),
            ]));
        }
        services_obj.set(key, entry);
        // Restart may have healed state (certs/keys); reload.
        state = crate::state::load();
    }

    // Usage poll + expiry/limit enforcement.
    let usage = crate::usage::poll(&mut state);
    let signature = crate::usage::active_signature(&state);
    let prev_signature = wd.get_str("active_signature").to_string();
    let mut enforcement = obj(vec![("action", s("none"))]);
    if !prev_signature.is_empty() && prev_signature != signature {
        log_line(&format!(
            "watchdog: active user set changed ({} -> {}); re-syncing to enforce expiry/limits",
            prev_signature, signature
        ));
        let before =
            std::fs::read_to_string(crate::singbox::config_path()).unwrap_or_default();
        let report = crate::singbox::sync(&state);
        let healed = crate::state::load();
        let wsfront = services::sync_wsfront(&healed);
        let front_failed =
            crate::singbox::front_needed(&healed) && !wsfront.get_bool("running");
        let singbox = services::reconcile_singbox(&healed, &before, front_failed);
        enforcement = obj(vec![
            ("action", s("resync")),
            ("sync", report),
            ("wsfront", wsfront),
            ("singbox", singbox),
        ]);
        state = healed;
    }

    wd.set("services", services_obj);
    wd.set("active_signature", s(&signature));
    wd.set("updated_at", n(now));
    wd.set("tick_secs", n(tick_secs() as i64));
    save_state(&wd);

    obj(vec![
        ("ok", b(true)),
        ("time", n(now)),
        ("events", arr(events)),
        ("usage", usage),
        ("enforcement", enforcement),
        ("watchdog", status(&state)),
    ])
}

/// Watchdog status for `status` / `services status` / panel:
/// per-service restart counters, backoff and last error, merged
/// with live pid/running from the pidfiles.
pub fn status(state: &State) -> J {
    let wd = load_state();
    let services_obj = wd.get("services").cloned().unwrap_or(obj(vec![]));
    let mut list: Vec<J> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for desired in desired_services(state) {
        seen.push(desired.key.clone());
        let entry = services_obj.get(&desired.key).cloned().unwrap_or(obj(vec![]));
        let pid = helpers::read_pid(&desired.key).unwrap_or(0);
        list.push(obj(vec![
            ("service", s(&desired.key)),
            ("label", s(&desired.label)),
            ("desired", b(true)),
            ("running", b(helpers::pid_alive(pid))),
            ("pid", n(pid)),
            ("restarts", n(entry.get_i64("restarts"))),
            (
                "consecutive_failures",
                n(entry.get_i64("consecutive_failures")),
            ),
            ("last_restart_at", n(entry.get_i64("last_restart_at"))),
            ("next_retry_at", n(entry.get_i64("next_retry_at"))),
            ("last_error", s(entry.get_str("last_error"))),
            ("exhausted", b(entry.get_bool("exhausted"))),
        ]));
    }
    // Services the watchdog has history for but that are no longer
    // desired (stopped/removed) stay visible with desired=false.
    if let J::Obj(pairs) = &services_obj {
        for (key, entry) in pairs {
            if seen.contains(key) {
                continue;
            }
            list.push(obj(vec![
                ("service", s(key)),
                ("label", s(key)),
                ("desired", b(false)),
                ("running", b(helpers::is_running(key))),
                ("pid", n(helpers::read_pid(key).unwrap_or(0))),
                ("restarts", n(entry.get_i64("restarts"))),
                (
                    "consecutive_failures",
                    n(entry.get_i64("consecutive_failures")),
                ),
                ("last_restart_at", n(entry.get_i64("last_restart_at"))),
                ("next_retry_at", n(entry.get_i64("next_retry_at"))),
                ("last_error", s(entry.get_str("last_error"))),
                ("exhausted", b(entry.get_bool("exhausted"))),
            ]));
        }
    }
    obj(vec![
        ("enabled", b(true)),
        ("tick_secs", n(tick_secs() as i64)),
        ("updated_at", n(wd.get_i64("updated_at"))),
        ("services", arr(list)),
        ("log", s(&log_path().display().to_string())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_base_env_default() {
        // Default when unset/invalid; exact value only matters live.
        assert!(backoff_base() >= 1);
        assert!(tick_secs() >= 1);
    }
}
