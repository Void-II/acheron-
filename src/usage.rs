//! Per-user traffic counting + expiry/limit enforcement (0.3.2).
//!
//! Mechanism, verified 2027-01-01 against the pinned builds
//! (sing-box 1.13.8 official, Xray 25.3.6):
//! - sing-box `experimental.v2ray_api` is NOT in the official build
//!   (no `with_v2ray_api` tag; enabling it is a fatal config error),
//!   so cumulative per-user stats counters do not exist there.
//! - clash_api `/connections` DOES track every routed connection
//!   with exact upload/download bytes while it is open. It carries
//!   no user field, but sing-box echoes the matched route rule
//!   (`inbound=in-ws auth_user=<name> => route(...)`), and Acheron
//!   emits one single-auth_user rule per (inbound, user) — base,
//!   WS/XHTTP variants and ShadowTLS detour alike — so each
//!   connection attributes to exactly one user. `chains`
//!   (`route-user-<id>`) is a fallback attribution.
//! - Every user path ends in a sing-box route rule: direct
//!   inbounds (Reality/WS/gRPC/trojan/SS/AnyTLS/hy2/TUIC), WS
//!   variants behind the Xray front (fallback -> loopback WS
//!   inbound), XHTTP (Xray -> per-user SOCKS loopback). Clash is
//!   therefore the single counting source; Xray stats are NOT
//!   polled, they would double-count XHTTP. MTProto (mtg sidecar,
//!   no per-user accounts) is not counted.
//!
//! Polling: the serve loop polls every ACH_USAGE_POLL_MS
//! (default 250ms; localhost-fast flows can still slip between
//! polls, so the interval is deliberately short); the watchdog tick and `usage sync` poll too.
//! Per-connection baselines persist in run/usage-connections.json,
//! deltas accumulate into state.json upload/download/used bytes,
//! so counters survive acheron/core restarts. A counter that goes
//! backwards (core restart reusing an id) counts its current value
//! as the delta. Honest limit: clash only lists OPEN connections,
//! so a connection that opens and closes between polls, and the
//! tail bytes after the last poll before close, are missed —
//! counting is approximate, tightest on long-lived flows.
//!
//! Enforcement: a user at/over traffic_limit_bytes or past
//! expire_at is excluded from generated configs (User::active);
//! the watchdog re-syncs when the active set changes and sub
//! fetch refuses expired/exhausted users.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::{State, User};
use crate::singbox::{routing_tag, CLASH_API_PORT};
use crate::util;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub const LIMITATION: &str = "counting polls sing-box clash_api /connections (default every 250ms in serve) and attributes by the matched auth_user route rule; connections that open and close between polls and tail bytes after the last poll are missed, MTProto sidecar traffic is not counted, and v2ray_api is not compiled into the pinned sing-box 1.13.8 build";

fn connections_path() -> PathBuf {
    util::home_dir().join("run").join("usage-connections.json")
}

/// Subscription-Userinfo header value (upload/download/total/expire).
pub fn subscription_userinfo(u: &User) -> String {
    format!(
        "upload={}; download={}; total={}; expire={}",
        u.upload_bytes.max(0),
        u.download_bytes.max(0),
        u.traffic_limit_bytes.max(0),
        u.expiry_unix.max(0)
    )
}

/// Usage metadata object shared by sub fetch / check / user views.
/// Aliases (limit_bytes, expires_at) are the panel-facing names;
/// traffic_limit_bytes / expire_at / expiry_unix are kept.
pub fn user_usage_json(u: &User) -> J {
    obj(vec![
        ("used_bytes", n(u.used_bytes)),
        ("upload_bytes", n(u.upload_bytes)),
        ("download_bytes", n(u.download_bytes)),
        ("traffic_limit_bytes", n(u.traffic_limit_bytes)),
        ("limit_bytes", n(u.traffic_limit_bytes)),
        ("remaining_bytes", n(u.remaining_bytes())),
        ("expire_at", n(u.expiry_unix)),
        ("expires_at", n(u.expiry_unix)),
        ("expiry_unix", n(u.expiry_unix)),
        ("expired", b(u.expired())),
        ("traffic_exceeded", b(u.traffic_exceeded())),
        ("subscription_userinfo", s(&subscription_userinfo(u))),
    ])
}

fn http_get(port: u16, path: &str, token: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )
    .map_err(|e| format!("connect 127.0.0.1:{}: {}", port, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let auth = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {}\r\n", token)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Connection: close\r\n\r\n",
        path, auth
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {}", e))?;
    let mut text = String::new();
    stream
        .read_to_string(&mut text)
        .map_err(|e| format!("read: {}", e))?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    if !head.contains(" 200") {
        return Err(format!(
            "clash_api HTTP {}",
            head.lines().next().unwrap_or("?").trim()
        ));
    }
    Ok(body.to_string())
}

/// Attribute one clash connection to a user id. Order: explicit
/// metadata user fields (newer cores), the matched rule's single
/// `auth_user=<name>` (matched against known names, longest first
/// so prefix names and names with spaces/emoji stay exact), then
/// a `route-user-<id>` chain element.
fn attribute(state: &State, conn: &J) -> Option<String> {
    let meta = conn.get("metadata").cloned().unwrap_or(J::Null);
    for key in ["inboundUser", "inbound_user", "user", "authUser"] {
        let name = meta.get_str(key);
        if !name.is_empty() {
            if let Some(u) = state.find_user(name) {
                return Some(u.id.clone());
            }
        }
    }
    let rule = conn.get_str("rule");
    if rule.contains("auth_user=") {
        let mut users: Vec<&User> = state.users.iter().collect();
        users.sort_by_key(|u| std::cmp::Reverse(u.name.len()));
        for u in users {
            if u.name.is_empty() {
                continue;
            }
            let needle = format!("auth_user={}", u.name);
            if let Some(pos) = rule.find(&needle) {
                let after = &rule[pos + needle.len()..];
                if after.is_empty()
                    || after.starts_with(' ')
                    || after.starts_with("=>")
                {
                    return Some(u.id.clone());
                }
            }
        }
    }
    for chain in conn.get_arr("chains") {
        let tag = chain.as_str();
        for u in &state.users {
            if tag == routing_tag(&format!("user-{}", u.id)) {
                return Some(u.id.clone());
            }
        }
    }
    None
}

/// Delta for one counter; backwards = reset/id reuse, count current.
fn delta(cur: i64, prev: i64) -> i64 {
    if cur >= prev {
        cur - prev
    } else {
        cur.max(0)
    }
}

type Added = Vec<(String, i64, i64)>; // (user id, upload, download)

fn add_delta(added: &mut Added, id: &str, up: i64, down: i64) {
    if let Some(e) = added.iter_mut().find(|(i, _, _)| i == id) {
        e.1 += up;
        e.2 += down;
    } else {
        added.push((id.to_string(), up, down));
    }
}

/// Poll clash_api /connections, collecting per-user deltas since
/// the last poll (baselines in run/usage-connections.json).
fn poll_clash(state: &State, added: &mut Added) -> J {
    let fail = |reachable: bool, e: &str| {
        obj(vec![
            ("reachable", b(reachable)),
            ("connections", n(0)),
            ("attributed_bytes", n(0)),
            ("attributed_upload_bytes", n(0)),
            ("attributed_download_bytes", n(0)),
            ("unattributed_bytes", n(0)),
            ("download_total", n(0)),
            ("upload_total", n(0)),
            ("error", s(e)),
        ])
    };
    let body = match http_get(CLASH_API_PORT, "/connections", &state.api_token) {
        Ok(v) => v,
        Err(e) => return fail(false, &e),
    };
    let parsed = match J::parse(&body) {
        Ok(v) => v,
        Err(e) => return fail(true, &format!("bad clash_api JSON: {}", e)),
    };
    // Baselines: current format {connections:{id:{up,down,user}},...};
    // pre-0.3.2 flat {id:{...}} is read too.
    let prev_text = std::fs::read_to_string(connections_path()).unwrap_or_default();
    let prev_root = J::parse(&prev_text).unwrap_or(J::Obj(Vec::new()));
    let prev = prev_root
        .get("connections")
        .cloned()
        .unwrap_or_else(|| prev_root.clone());
    let mut next: Vec<(String, J)> = Vec::new();
    let (mut attr_up, mut attr_down, mut unattributed) = (0i64, 0i64, 0i64);
    let conns = parsed.get_arr("connections");
    for conn in conns {
        let id = conn.get_str("id").to_string();
        if id.is_empty() {
            continue;
        }
        let up = conn.get_i64("upload").max(0);
        let down = conn.get_i64("download").max(0);
        let (pup, pdown) = prev
            .get(&id)
            .map(|v| (v.get_i64("up"), v.get_i64("down")))
            .unwrap_or((0, 0));
        let (dup, ddown) = (delta(up, pup), delta(down, pdown));
        let user_id = attribute(state, conn).unwrap_or_default();
        if dup + ddown > 0 {
            if user_id.is_empty() {
                unattributed += dup + ddown;
            } else {
                attr_up += dup;
                attr_down += ddown;
                add_delta(added, &user_id, dup, ddown);
            }
        }
        next.push((
            id,
            obj(vec![("up", n(up)), ("down", n(down)), ("user", s(&user_id))]),
        ));
    }
    let _ = util::ensure_dirs();
    let _ = util::write_atomic(
        &connections_path(),
        &obj(vec![
            ("connections", J::Obj(next)),
            ("download_total", n(parsed.get_i64("downloadTotal"))),
            ("upload_total", n(parsed.get_i64("uploadTotal"))),
            ("updated_at", n(util::now_unix())),
        ])
        .stringify(),
    );
    obj(vec![
        ("reachable", b(true)),
        ("connections", n(conns.len() as i64)),
        ("attributed_bytes", n(attr_up + attr_down)),
        ("attributed_upload_bytes", n(attr_up)),
        ("attributed_download_bytes", n(attr_down)),
        ("unattributed_bytes", n(unattributed)),
        ("download_total", n(parsed.get_i64("downloadTotal"))),
        ("upload_total", n(parsed.get_i64("uploadTotal"))),
        ("error", s("")),
    ])
}

/// Serialize polls across processes (serve poll thread, watchdog,
/// CLI `usage sync`): without it two polls read the same baselines
/// and double-count. Stale locks (>10s) are broken.
struct PollLock(PathBuf);
impl Drop for PollLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn poll_lock() -> Option<PollLock> {
    let _ = util::ensure_dirs();
    let path = util::home_dir().join("run").join("usage.lock");
    for _ in 0..100 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Some(PollLock(path)),
            Err(_) => {
                if let Ok(meta) = std::fs::metadata(&path) {
                    if let Ok(mtime) = meta.modified() {
                        if mtime.elapsed().map(|d| d.as_secs() > 10).unwrap_or(false) {
                            let _ = std::fs::remove_file(&path);
                            continue;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    None
}

/// Poll clash_api, apply deltas to persisted counters, return the
/// usage report (also the `usage sync` API result). Deltas are
/// applied to a freshly reloaded state before saving so a 1s poll
/// cannot clobber a concurrent panel edit.
pub fn poll(state: &mut State) -> J {
    let _lock = poll_lock();
    let mut added: Added = Vec::new();
    let clash = poll_clash(state, &mut added);
    let total_added: i64 = added.iter().map(|(_, u, d)| u + d).sum();
    let mut save_error = String::new();
    if total_added > 0 {
        // Reload if the file on disk parses; else trust the caller.
        let disk_ok = std::fs::read_to_string(crate::state::state_path())
            .map(|t| J::parse(&t).is_ok())
            .unwrap_or(false);
        if disk_ok {
            *state = crate::state::load();
        }
        for (id, up, down) in &added {
            if let Some(u) = state.users.iter_mut().find(|u| &u.id == id) {
                u.add_usage(*up, *down);
            }
        }
        if let Err(e) = crate::state::save(state) {
            save_error = e;
        }
    }
    let users: Vec<J> = state
        .users
        .iter()
        .map(|u| {
            let (aup, adown) = added
                .iter()
                .find(|(i, _, _)| i == &u.id)
                .map(|(_, up, down)| (*up, *down))
                .unwrap_or((0, 0));
            let mut pairs: Vec<(String, J)> = vec![
                ("id".to_string(), s(&u.id)),
                ("name".to_string(), s(&u.name)),
                ("added_bytes".to_string(), n(aup + adown)),
                ("added_upload_bytes".to_string(), n(aup)),
                ("added_download_bytes".to_string(), n(adown)),
            ];
            if let J::Obj(usage) = user_usage_json(u) {
                pairs.extend(usage);
            }
            J::Obj(pairs)
        })
        .collect();
    obj(vec![
        ("ok", b(save_error.is_empty())),
        ("added_bytes", n(total_added)),
        (
            "added_upload_bytes",
            n(added.iter().map(|(_, u, _)| u).sum::<i64>()),
        ),
        (
            "added_download_bytes",
            n(added.iter().map(|(_, _, d)| d).sum::<i64>()),
        ),
        (
            "sources",
            obj(vec![
                ("clash_api", clash),
                (
                    "xray_stats",
                    obj(vec![
                        ("reachable", b(false)),
                        ("attributed_bytes", n(0)),
                        (
                            "error",
                            s("not polled: XHTTP/WS-variant traffic is counted once via clash_api; xray stats would double-count"),
                        ),
                    ]),
                ),
            ]),
        ),
        ("users", arr(users)),
        ("limitation", s(LIMITATION)),
        ("error", s(&save_error)),
    ])
}

/// Serve-loop poll interval (ACH_USAGE_POLL_MS, default 250).
pub fn poll_interval() -> Duration {
    let ms = std::env::var("ACH_USAGE_POLL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v >= 50)
        .unwrap_or(250);
    Duration::from_millis(ms)
}

/// Signature of the active-user set; the watchdog compares it
/// across ticks to catch expiry/limit crossings between syncs.
pub fn active_signature(state: &State) -> String {
    let mut ids: Vec<&str> = state
        .users
        .iter()
        .filter(|u| u.active())
        .map(|u| u.id.as_str())
        .collect();
    ids.sort();
    ids.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::User;

    #[test]
    fn userinfo_and_remaining() {
        let mut u = User {
            id: "u1".into(),
            name: "alice".into(),
            uuid: "x".into(),
            traffic_limit_bytes: 1000,
            expiry_unix: 1893456000,
            ..User::default()
        };
        u.add_usage(50, 200);
        assert_eq!(u.used_bytes, 250);
        assert_eq!(u.remaining_bytes(), 750);
        assert_eq!(
            subscription_userinfo(&u),
            "upload=50; download=200; total=1000; expire=1893456000"
        );
        let j = user_usage_json(&u);
        assert_eq!(j.get_i64("expires_at"), 1893456000);
        assert_eq!(j.get_i64("limit_bytes"), 1000);
        assert_eq!(j.get_i64("remaining_bytes"), 750);
        u.reset_usage();
        assert_eq!((u.used_bytes, u.upload_bytes, u.download_bytes), (0, 0, 0));
        u.set_used(300);
        assert_eq!((u.used_bytes, u.download_bytes), (300, 300));
    }

    #[test]
    fn legacy_used_bytes_becomes_download() {
        let j = J::parse(r#"{"id":"u1","name":"a","used_bytes":123}"#).unwrap();
        let u = User::from_json(&j);
        assert_eq!((u.used_bytes, u.upload_bytes, u.download_bytes), (123, 0, 123));
        let j = J::parse(
            r#"{"id":"u1","name":"a","used_bytes":999,"upload_bytes":10,"download_bytes":20}"#,
        )
        .unwrap();
        let u = User::from_json(&j);
        assert_eq!(u.used_bytes, 30);
    }

    #[test]
    fn attribute_by_rule_chain_and_metadata() {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".into(),
            name: "🔥 Mahdi".into(),
            uuid: "x".into(),
            ..User::default()
        });
        st.users.push(User {
            id: "u2".into(),
            name: "alice".into(),
            uuid: "y".into(),
            ..User::default()
        });
        // Variant connection: shared outbound chain, rule attributes.
        let by_rule = J::parse(
            r#"{"id":"c1","upload":10,"download":20,"chains":["out-direct"],"rule":"inbound=in-ws-v-direct auth_user=🔥 Mahdi => route(out-direct)","metadata":{"type":"vless/in-ws-v-direct"}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &by_rule).as_deref(), Some("u1"));
        let by_chain = J::parse(
            r#"{"id":"c2","chains":["out-direct","route-user-u2"],"rule":"","metadata":{}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &by_chain).as_deref(), Some("u2"));
        let by_meta = J::parse(
            r#"{"id":"c3","chains":[],"metadata":{"inboundUser":"alice"}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &by_meta).as_deref(), Some("u2"));
        let none = J::parse(r#"{"id":"c4","chains":["direct"],"metadata":{}}"#).unwrap();
        assert_eq!(attribute(&st, &none), None);
        // Prefix name must not steal a longer name's connection.
        let prefix = J::parse(
            r#"{"id":"c5","chains":[],"rule":"inbound=in-ws auth_user=alice2 => route(out-direct)","metadata":{}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &prefix), None);
    }

    #[test]
    fn delta_handles_reset() {
        assert_eq!(delta(150, 100), 50);
        assert_eq!(delta(100, 100), 0);
        assert_eq!(delta(30, 100), 30); // core restart / id reuse
    }
}
