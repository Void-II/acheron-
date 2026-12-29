//! Port detection / suggestion / map (0.3.0).
//!
//! Altare-style sandboxes allocate a handful of public ports and the
//! panel cannot guess which are free: SSH, the panel API and other
//! tenants' processes may already listen. This module answers from
//! the kernel (`/proc/net/tcp{,6}` state 0A = LISTEN, `/proc/net/
//! udp{,6}` bound sockets) plus a real try-bind, never from `ss`/`ip`
//! (absent in sandboxes). One allocated port = one owner regardless
//! of TCP/UDP, matching model::validate.

use crate::helpers;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::State;
use std::collections::BTreeMap;
use std::net::{TcpListener, UdpSocket};

/// Parse one /proc/net/{tcp,tcp6,udp,udp6} file into port -> protos.
/// TCP counts only LISTEN (st 0A); UDP counts bound local ports.
fn parse_proc_net(text: &str, proto: &str, out: &mut BTreeMap<u16, Vec<String>>) {
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let local = cols[1];
        let st = cols[3];
        if proto.starts_with("tcp") && st != "0A" {
            continue;
        }
        let Some((_, port_hex)) = local.rsplit_once(':') else { continue };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
        if port == 0 {
            continue;
        }
        let entry = out.entry(port).or_default();
        if !entry.iter().any(|p| p == proto) {
            entry.push(proto.to_string());
        }
    }
}

/// All currently listening/bound local ports from /proc.
pub fn listening_ports() -> BTreeMap<u16, Vec<String>> {
    let mut out = BTreeMap::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        if let Ok(text) = std::fs::read_to_string(format!("/proc/net/{}", proto)) {
            parse_proc_net(&text, proto, &mut out);
        }
    }
    out
}

/// Real bind probe: TCP and UDP on 0.0.0.0 (one-owner rule). The
/// sockets are dropped immediately; this proves the port was free
/// at probe time, it does not reserve it.
pub fn try_bind(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    TcpListener::bind(("0.0.0.0", port)).is_ok()
        && UdpSocket::bind(("0.0.0.0", port)).is_ok()
}

/// Static reserved ranges (mirrors model::validate) + known
/// panel/SSH ports. Returns the owner label if reserved.
pub fn reserved_reason(state: &State, port: u16) -> Option<String> {
    let statik = match port {
        22 => Some("ssh"),
        9050..=9149 => Some("tor socks range"),
        18081..=18180 => Some("psiphon socks range"),
        19090 => Some("clash api"),
        19094 => Some("xray stats api"),
        19100..=19999 => Some("helper/loopback range"),
        _ => None,
    };
    if let Some(w) = statik {
        return Some(format!("reserved {} port", w));
    }
    state
        .known_reserved_ports()
        .into_iter()
        .find(|(p, _)| *p == port)
        .map(|(_, label)| label)
}

/// Who owns `port` in state, if anyone: (owner label, kind).
/// kind: inbound|dns|panel|ssh|helper|loopback.
pub fn state_owner(state: &State, port: u16) -> Option<(String, String)> {
    for i in &state.inbounds {
        if i.port == port {
            return Some((
                format!("inbound '{}' ({})", i.name, i.protocol),
                "inbound".to_string(),
            ));
        }
    }
    for d in &state.dns_tunnels {
        if d.listen_port == port {
            return Some((
                format!("dns tunnel '{}' ({})", d.name, d.kind),
                "dns".to_string(),
            ));
        }
    }
    if state.engine_port == port && port != 0 {
        return Some(("panel API port".to_string(), "panel".to_string()));
    }
    if state.ssh_port == port && port != 0 {
        return Some(("SSH port".to_string(), "ssh".to_string()));
    }
    for o in &state.outbounds {
        if let Some(p) = helpers::socks_port(state, o) {
            if p == port as i64 {
                return Some((
                    format!("helper socks for outbound '{}' ({})", o.name, o.kind),
                    "helper".to_string(),
                ));
            }
        }
    }
    // Loopback front/socks ports from the front plan.
    for front in crate::singbox::front_plan(state) {
        let mut loopbacks = vec![front.base_loopback_port];
        loopbacks.extend(front.variants.iter().map(|v| v.loopback_port));
        if front.socks_base_port != 0 {
            loopbacks.push(front.socks_base_port);
            loopbacks.extend(front.variants.iter().map(|v| v.socks_port));
        }
        if loopbacks.contains(&port) {
            return Some((
                format!("loopback port for inbound '{}'", front.inbound_id),
                "loopback".to_string(),
            ));
        }
    }
    None
}

/// Is the process that should own this state port actually running?
fn owner_running(state: &State, port: u16) -> bool {
    for i in &state.inbounds {
        if i.port == port {
            return if i.is_mtproto() {
                helpers::is_running(&crate::services::mtproto_key(i))
            } else if i.is_ws() || i.is_xhttp() {
                helpers::is_running("wsfront") || helpers::is_running("singbox")
            } else {
                helpers::is_running("singbox")
            };
        }
    }
    for d in &state.dns_tunnels {
        if d.listen_port == port {
            return helpers::is_running(&crate::dns::key(d));
        }
    }
    if state.engine_port == port && port != 0 {
        return helpers::is_running("panel-api");
    }
    false
}

/// Full verdict for one candidate port.
pub fn check(state: &State, port: u16) -> J {
    let listening = listening_ports();
    check_with(state, port, &listening)
}

fn check_with(state: &State, port: u16, listening: &BTreeMap<u16, Vec<String>>) -> J {
    let owner = state_owner(state, port);
    let reserved = reserved_reason(state, port);
    let is_listening = listening.contains_key(&port);
    let bindable = !is_listening && try_bind(port);
    let free = owner.is_none() && reserved.is_none() && bindable;
    let reason = if let Some((label, _)) = &owner {
        format!("owned by {}", label)
    } else if let Some(r) = &reserved {
        format!("collides with {}", r)
    } else if is_listening {
        format!(
            "already listening ({})",
            listening.get(&port).map(|v| v.join(",")).unwrap_or_default()
        )
    } else if !bindable {
        "try-bind failed (occupied or not permitted)".to_string()
    } else {
        String::new()
    };
    obj(vec![
        ("port", n(port as i64)),
        ("free", b(free)),
        ("listening", b(is_listening)),
        (
            "protos",
            arr(listening
                .get(&port)
                .map(|v| v.iter().map(|p| s(p)).collect())
                .unwrap_or_default()),
        ),
        ("bindable", b(bindable)),
        ("owner", s(owner.as_ref().map(|(l, _)| l.as_str()).unwrap_or(""))),
        ("owner_kind", s(owner.as_ref().map(|(_, k)| k.as_str()).unwrap_or(""))),
        ("reserved", s(reserved.as_deref().unwrap_or(""))),
        ("reason", s(&reason)),
    ])
}

/// Suggest `count` free ports: scan from `start` (default 24000,
/// above every helper/loopback range) upward, wrapping to 1025.
/// Skips state-owned, reserved, listening and non-bindable ports,
/// so SSH/panel/inbound ports are never suggested.
pub fn suggest(state: &State, count: usize, start: u16) -> Vec<u16> {
    let listening = listening_ports();
    let start = if start == 0 { 24000 } else { start };
    let mut out: Vec<u16> = Vec::new();
    let mut scan = |from: u32, to: u32, out: &mut Vec<u16>| {
        let mut p = from;
        while p <= to && out.len() < count {
            let port = p as u16;
            p += 1;
            if out.contains(&port) {
                continue;
            }
            if state_owner(state, port).is_some()
                || reserved_reason(state, port).is_some()
                || listening.contains_key(&port)
            {
                continue;
            }
            if try_bind(port) {
                out.push(port);
            }
        }
    };
    scan(start as u32, 65535, &mut out);
    if out.len() < count {
        scan(1025, start.saturating_sub(1) as u32, &mut out);
    }
    out
}

/// Port map for status/panel: every state-owned port with live
/// listening/conflict state, every listening port (owned or not),
/// reserved panel/SSH ports, and fresh suggestions.
pub fn port_map(state: &State) -> J {
    let listening = listening_ports();
    let mut owned: Vec<J> = Vec::new();
    let mut push_owned = |port: u16, owner: String, kind: &str, enabled: bool| {
        if port == 0 {
            return;
        }
        let is_listening = listening.contains_key(&port);
        let running = owner_running(state, port);
        owned.push(obj(vec![
            ("port", n(port as i64)),
            ("owner", s(&owner)),
            ("kind", s(kind)),
            ("enabled", b(enabled)),
            ("listening", b(is_listening)),
            ("owner_running", b(running)),
            // Listening but our owner process is dead: something else
            // grabbed the port (or a stale process holds it).
            ("conflict", b(is_listening && !running && kind != "ssh")),
            (
                "protos",
                arr(listening
                    .get(&port)
                    .map(|v| v.iter().map(|p| s(p)).collect())
                    .unwrap_or_default()),
            ),
        ]));
    };
    for i in &state.inbounds {
        push_owned(
            i.port,
            format!("inbound '{}' ({})", i.name, i.protocol),
            "inbound",
            i.enabled,
        );
    }
    for d in &state.dns_tunnels {
        push_owned(
            d.listen_port,
            format!("dns tunnel '{}' ({})", d.name, d.kind),
            "dns",
            d.enabled,
        );
    }
    if state.engine_port != 0 {
        push_owned(state.engine_port, "panel API port".to_string(), "panel", true);
    }
    if state.ssh_port != 0 {
        push_owned(state.ssh_port, "SSH port".to_string(), "ssh", true);
    }
    let listening_list: Vec<J> = listening
        .iter()
        .map(|(port, protos)| {
            let owner = state_owner(state, *port);
            obj(vec![
                ("port", n(*port as i64)),
                ("protos", arr(protos.iter().map(|p| s(p)).collect())),
                (
                    "owner",
                    s(owner.as_ref().map(|(l, _)| l.as_str()).unwrap_or("")),
                ),
                (
                    "owner_kind",
                    s(owner.as_ref().map(|(_, k)| k.as_str()).unwrap_or("")),
                ),
            ])
        })
        .collect();
    let reserved: Vec<J> = state
        .known_reserved_ports()
        .iter()
        .map(|(p, label)| obj(vec![("port", n(*p as i64)), ("owner", s(label))]))
        .collect();
    obj(vec![
        ("owned", arr(owned)),
        ("listening", arr(listening_list)),
        ("reserved", arr(reserved)),
        (
            "suggested",
            arr(suggest(state, 3, 0).iter().map(|p| n(*p as i64)).collect()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Inbound;

    #[test]
    fn proc_net_parse_listen_only() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                   0: 00000000:63B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345\n\
                   1: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12346\n";
        let mut out = BTreeMap::new();
        parse_proc_net(tcp, "tcp", &mut out);
        assert!(out.contains_key(&25523)); // 0x63B3 LISTEN
        assert!(!out.contains_key(&8080)); // ESTABLISHED ignored
        let udp = "  sl  local_address rem_address   st\n  0: 00000000:0035 00000000:0000 07\n";
        parse_proc_net(udp, "udp", &mut out);
        assert!(out.contains_key(&53));
    }

    #[test]
    fn suggest_avoids_owned_reserved_and_listening() {
        // Find a base with 4 consecutive bindable ports (the test
        // host may have real services on the usual candidates).
        let empty = State::default_state();
        let mut base = 24000u16;
        let held = loop {
            let candidates = suggest(&empty, 4, base);
            if candidates.len() == 4 && candidates[3] == candidates[0] + 3 {
                base = candidates[0];
                match TcpListener::bind(("0.0.0.0", base + 3)) {
                    Ok(l) => break l,
                    Err(_) => base += 10,
                }
            } else {
                base += 10;
            }
            assert!(base < 60000, "no free port block for test");
        };
        let mut st = State::default_state();
        st.engine_port = base;
        st.ssh_port = base + 1;
        st.inbounds.push(Inbound {
            id: "ws".into(),
            name: "WS".into(),
            protocol: "vless-ws".into(),
            port: base + 2,
            ..Inbound::default()
        });
        let got = suggest(&st, 3, base);
        assert_eq!(got.len(), 3);
        for p in &got {
            assert!(
                ![base, base + 1, base + 2, base + 3, 19090, 19094].contains(p),
                "{}",
                p
            );
            assert!(try_bind(*p));
        }
        let verdict = check(&st, base + 2);
        assert!(!verdict.get_bool("free"));
        assert!(verdict.get_str("reason").contains("WS"));
        let verdict = check(&st, base + 3);
        assert!(!verdict.get_bool("free"));
        assert!(verdict.get_bool("listening"));
        let map = port_map(&st);
        assert_eq!(map.get_arr("owned").len(), 3);
        assert_eq!(map.get_arr("suggested").len(), 3);
        drop(held);
    }
}
