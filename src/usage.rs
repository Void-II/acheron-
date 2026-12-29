//! Per-user traffic counting + expiry/limit enforcement (0.3.0).
//!
//! Honest limitation, verified live 2026-12-29 against the pinned
//! builds: sing-box 1.13.8's clash_api `/connections` stays empty
//! (no connection tracking in the official build) and its
//! v2ray_api is not compiled in (`with_v2ray_api` tag absent —
//! enabling it is a fatal config error); Xray 25.3.6 stats counters
//! stay at zero for XHTTP fallback traffic. So counting polls both
//! sources and adds whatever deltas they actually report — on a
//! build where either counter moves, used_bytes follows it; on the
//! pinned builds the counters currently report nothing and
//! used_bytes only moves when the panel sets it. That is reported
//! in every usage result (`limitation`), never faked.
//!
//! Enforcement does not depend on the counters: a user at/over
//! traffic_limit_bytes or past expire_at is excluded from the
//! generated sing-box/Xray configs (User::active) on the next sync,
//! the watchdog tick syncs when the active set changes, and sub
//! fetch refuses expired/exhausted users.

use crate::helpers;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::{State, User};
use crate::singbox::{routing_tag, CLASH_API_PORT, XRAY_STATS_PORT};
use crate::util;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub const LIMITATION: &str = "clash_api /connections and xray stats report no per-user bytes on the pinned sing-box 1.13.8 / xray 25.3.6 builds (verified live); counting polls both and applies real deltas when a build reports them, otherwise used_bytes only moves when set via API";

fn connections_path() -> PathBuf {
    util::home_dir().join("run").join("usage-connections.json")
}

/// Subscription-Userinfo header value (upload/download/total/expire).
pub fn subscription_userinfo(u: &User) -> String {
    format!(
        "upload=0; download={}; total={}; expire={}",
        u.used_bytes.max(0),
        u.traffic_limit_bytes.max(0),
        u.expiry_unix.max(0)
    )
}

/// Usage metadata object shared by sub fetch / check / user views.
pub fn user_usage_json(u: &User) -> J {
    obj(vec![
        ("used_bytes", n(u.used_bytes)),
        ("traffic_limit_bytes", n(u.traffic_limit_bytes)),
        ("remaining_bytes", n(u.remaining_bytes())),
        ("expire_at", n(u.expiry_unix)),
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
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    Ok(body.to_string())
}

/// Attribute one clash connection to a user id: explicit metadata
/// user fields first, then the routing selector tag in chains
/// (`route-user-<id>`), which is how sing-box names attachments.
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

/// Poll clash_api /connections, adding per-connection deltas since
/// the last poll (tracked in run/usage-connections.json).
fn poll_clash(state: &State, added: &mut Vec<(String, i64)>) -> J {
    let body = match http_get(CLASH_API_PORT, "/connections", &state.api_token) {
        Ok(v) => v,
        Err(e) => {
            return obj(vec![
                ("reachable", b(false)),
                ("connections", n(0)),
                ("attributed_bytes", n(0)),
                ("error", s(&e)),
            ])
        }
    };
    let parsed = match J::parse(&body) {
        Ok(v) => v,
        Err(e) => {
            return obj(vec![
                ("reachable", b(true)),
                ("connections", n(0)),
                ("attributed_bytes", n(0)),
                ("error", s(&format!("bad clash_api JSON: {}", e))),
            ])
        }
    };
    let prev_text = std::fs::read_to_string(connections_path()).unwrap_or_default();
    let prev = J::parse(&prev_text).unwrap_or(J::Obj(Vec::new()));
    let mut next: Vec<(String, J)> = Vec::new();
    let mut attributed: i64 = 0;
    let conns = parsed.get_arr("connections");
    for conn in conns {
        let id = conn.get_str("id").to_string();
        let up = conn.get_i64("upload").max(0);
        let down = conn.get_i64("download").max(0);
        let user_id = attribute(state, conn).unwrap_or_default();
        if !id.is_empty() {
            let (pup, pdown) = prev
                .get(&id)
                .map(|v| (v.get_i64("up"), v.get_i64("down")))
                .unwrap_or((0, 0));
            let delta = (up - pup).max(0) + (down - pdown).max(0);
            if delta > 0 && !user_id.is_empty() {
                attributed += delta;
                if let Some(e) = added.iter_mut().find(|(i, _)| *i == user_id) {
                    e.1 += delta;
                } else {
                    added.push((user_id.clone(), delta));
                }
            }
            next.push((
                id,
                obj(vec![("up", n(up)), ("down", n(down)), ("user", s(&user_id))]),
            ));
        }
    }
    let _ = util::ensure_dirs();
    let _ = util::write_atomic(&connections_path(), &J::Obj(next).stringify());
    obj(vec![
        ("reachable", b(true)),
        ("connections", n(conns.len() as i64)),
        ("attributed_bytes", n(attributed)),
        (
            "download_total",
            n(parsed.get_i64("downloadTotal")),
        ),
        ("upload_total", n(parsed.get_i64("uploadTotal"))),
        ("error", s("")),
    ])
}

/// Poll Xray front stats (`xray api statsquery -reset`): values are
/// deltas since the last reset, keyed user>>><email>>>traffic>>>*.
fn poll_xray(state: &State, added: &mut Vec<(String, i64)>) -> J {
    if !helpers::is_running("wsfront") {
        return obj(vec![
            ("reachable", b(false)),
            ("attributed_bytes", n(0)),
            ("error", s("xray front not running")),
        ]);
    }
    let Some(bin) = helpers::find_helper("xray") else {
        return obj(vec![
            ("reachable", b(false)),
            ("attributed_bytes", n(0)),
            ("error", s("xray binary not found")),
        ]);
    };
    let out = std::process::Command::new(&bin)
        .args([
            "api",
            "statsquery",
            &format!("--server=127.0.0.1:{}", XRAY_STATS_PORT),
            "-pattern",
            "user>>>",
            "-reset",
        ])
        .output();
    let out = match out {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            return obj(vec![
                ("reachable", b(false)),
                ("attributed_bytes", n(0)),
                (
                    "error",
                    s(&format!(
                        "xray statsquery failed: {}{}",
                        String::from_utf8_lossy(&o.stdout).trim(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                ),
            ])
        }
        Err(e) => {
            return obj(vec![
                ("reachable", b(false)),
                ("attributed_bytes", n(0)),
                ("error", s(&format!("run xray statsquery: {}", e))),
            ])
        }
    };
    let parsed = J::parse(&String::from_utf8_lossy(&out.stdout)).unwrap_or(J::Null);
    let mut attributed: i64 = 0;
    for stat in parsed.get_arr("stat") {
        let name = stat.get_str("name");
        let value = stat.get_i64("value").max(0);
        if value == 0 {
            continue;
        }
        // user>>><email>>>traffic>>>uplink|downlink
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[0] != "user" {
            continue;
        }
        if let Some(u) = state.find_user(parts[1]) {
            attributed += value;
            if let Some(e) = added.iter_mut().find(|(i, _)| *i == u.id) {
                e.1 += value;
            } else {
                added.push((u.id.clone(), value));
            }
        }
    }
    obj(vec![
        ("reachable", b(true)),
        ("attributed_bytes", n(attributed)),
        ("error", s("")),
    ])
}

/// Poll both sources, apply deltas to used_bytes, persist if any.
/// Returns the usage report (also the `usage sync` API result).
pub fn poll(state: &mut State) -> J {
    let mut added: Vec<(String, i64)> = Vec::new();
    let clash = poll_clash(state, &mut added);
    let xray = poll_xray(state, &mut added);
    let mut total_added: i64 = 0;
    for (id, delta) in &added {
        if let Some(u) = state.users.iter_mut().find(|u| &u.id == id) {
            u.used_bytes = u.used_bytes.saturating_add(*delta);
            total_added += delta;
        }
    }
    let mut save_error = String::new();
    if total_added > 0 {
        if let Err(e) = crate::state::save(state) {
            save_error = e;
        }
    }
    let users: Vec<J> = state
        .users
        .iter()
        .map(|u| {
            let mut pairs: Vec<(String, J)> = vec![
                ("id".to_string(), s(&u.id)),
                ("name".to_string(), s(&u.name)),
                (
                    "added_bytes".to_string(),
                    n(added
                        .iter()
                        .find(|(i, _)| i == &u.id)
                        .map(|(_, d)| *d)
                        .unwrap_or(0)),
                ),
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
            "sources",
            obj(vec![("clash_api", clash), ("xray_stats", xray)]),
        ),
        ("users", arr(users)),
        ("limitation", s(LIMITATION)),
        ("error", s(&save_error)),
    ])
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
        let u = User {
            id: "u1".into(),
            name: "alice".into(),
            uuid: "x".into(),
            traffic_limit_bytes: 1000,
            used_bytes: 250,
            expiry_unix: 1893456000,
            ..User::default()
        };
        assert_eq!(u.remaining_bytes(), 750);
        assert_eq!(
            subscription_userinfo(&u),
            "upload=0; download=250; total=1000; expire=1893456000"
        );
        let j = user_usage_json(&u);
        assert_eq!(j.get_i64("expire_at"), 1893456000);
        assert_eq!(j.get_i64("remaining_bytes"), 750);
    }

    #[test]
    fn attribute_by_chain_and_metadata() {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".into(),
            name: "alice".into(),
            uuid: "x".into(),
            ..User::default()
        });
        let by_chain = J::parse(
            r#"{"id":"c1","upload":10,"download":20,"chains":["route-user-u1","direct"],"metadata":{}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &by_chain).as_deref(), Some("u1"));
        let by_meta = J::parse(
            r#"{"id":"c2","upload":1,"download":2,"chains":[],"metadata":{"inboundUser":"alice"}}"#,
        )
        .unwrap();
        assert_eq!(attribute(&st, &by_meta).as_deref(), Some("u1"));
        let none = J::parse(r#"{"id":"c3","chains":["direct"],"metadata":{}}"#).unwrap();
        assert_eq!(attribute(&st, &none), None);
    }
}
