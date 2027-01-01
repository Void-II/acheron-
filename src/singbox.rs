//! sing-box config generation and sync.
//!
//! Design notes / honest limitations (std only, zero deps):
//! - `generate(&State)` is pure. Reality keypairs and TLS certs must already
//!   exist in state; `prepare(&mut State)` creates them (reality via the
//!   `sing-box generate reality-keypair` CLI, certs via the `openssl` CLI)
//!   and stores them. If those tools are absent, prepare returns named
//!   errors — it never invents placeholder keys.
//! - `sync(&State)` clones, prepares, writes etc/sing-box.json, persists
//!   any newly generated keys/certs back to state.json, and runs
//!   `sing-box check` only if a binary is actually present
//!   (`$ACH_HOME/bin/sing-box` or on PATH). It does not download anything.
//!   Callers holding a stale in-memory State should reload after sync, or
//!   call `prepare` themselves before save+sync.
//! - TLS inbounds reference cert files under etc/certs/<inbound-id>.crt/.key
//!   (materialized by prepare/sync from the PEMs stored in state), because
//!   sing-box `certificate_path`/`key_path` are unambiguous across versions.
//! - sing-box has no "fallback" outbound: routing_mode `fallback` is
//!   emitted as urltest with 10s interval and tolerance 0 (fast
//!   failover to the currently fastest member),
//!   interrupt_exist_connections=false.
//! - Each active user appears once per inbound with their own UUID.
//!   Route rules send auth_user (user name) to their effective
//!   attachment (user's outbounds, else inbound's, else direct) as a
//!   selector/urltest outbound tagged `route-user-<id>` /
//!   `route-inbound-<id>` / `route-default`; route.final is `block`.
//!   There is no group concept in state/API/sub; these tags are
//!   internal sing-box names only.
//! - XHTTP (vless-xhttp) is always Xray-front-owned: path fallbacks
//!   to loopback Xray XHTTP inbounds (base + per-outbound variants,
//!   same UUID), exiting via per-user SOCKS into sing-box auth_user
//!   routing. packet-up cannot traverse exact-path fallbacks.
//! - ShadowTLS is sing-box native (v3, handshake front domain,
//!   detour to a loopback Shadowsocks inbound); AnyTLS is sing-box
//!   native since 1.12 (pin 1.13.8). Neither has path variants.
//! - WS outbound variants: a WS inbound whose users have attached
//!   outbounds gets one extra loopback sing-box inbound per outbound
//!   (random stored path, same user UUIDs, route auth_user -> exactly
//!   that outbound). The public WS port is then owned by an Xray front
//!   (services::sync_wsfront): VLESS/VMess TCP+TLS, ALPN http/1.1,
//!   path fallbacks demux base + variant paths to the loopback
//!   inbounds; unknown paths are rejected (fail-closed). Base path
//!   keeps attachment-selected routing. gRPC/Reality get no variants.
//!   The loopback WS inbounds declare no Host header: behind
//!   cloudflared the Host is the tunnel hostname, direct it is the
//!   inbound host — path + UUID are the demux/auth, Host must not
//!   gate either hop. Xray fallbacks also cover `?ed=<n>` early-data
//!   query forms (fallback path matching is exact, query included),
//!   and the loopback transport accepts early data.
//! - Fail-closed: an attachment with no enabled members, and any outbound whose
//!   config is missing/invalid, is emitted as a `block` outbound under its
//!   normal tag so route rules still resolve and traffic is dropped
//!   instead of leaking direct.
//! - Helper-backed kinds (awg/openvpn/xray) route via a local SOCKS port:
//!   awg 19100+idx, openvpn 19200+idx, xray 19300+idx, where idx is the
//!   outbound's index in state.outbounds (matching helpers::socks_port).
//!   `extra.socks_port` overrides for those three kinds. tor is fixed at
//!   127.0.0.1:9050+n, psiphon at 127.0.0.1:18081+n, matching helpers.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::{valid_front_domain, Inbound, Outbound, State, DEFAULT_FRONT_SNI};
use crate::util;
use std::path::PathBuf;
use std::process::Command;

pub const CLASH_API_PORT: u16 = 19090;
/// Xray front stats API (dokodemo-door, loopback only).
pub const XRAY_STATS_PORT: u16 = 19094;
pub const TOR_SOCKS_PORT: u16 = 9050;
pub const PSIPHON_SOCKS_PORT: u16 = 18081;

pub fn inbound_tag(id: &str) -> String {
    format!("in-{}", id)
}
pub fn outbound_tag(id: &str) -> String {
    format!("out-{}", id)
}
/// Internal sing-box tag for one entity's attachment selector/urltest.
/// `owner` is `user-<id>` / `inbound-<id>` / `default` (model::Routing).
pub fn routing_tag(owner: &str) -> String {
    format!("route-{}", util::slug(owner))
}
pub fn variant_tag(inbound_id: &str, outbound_id: &str) -> String {
    format!("in-{}-v-{}", inbound_id, util::slug(outbound_id))
}

/// One per-outbound path variant: random path -> loopback inbound
/// routing allowed users to exactly this outbound. WS variants land
/// on a loopback sing-box WS inbound; XHTTP variants land on a
/// loopback Xray XHTTP inbound whose traffic exits via a per-variant
/// sing-box SOCKS inbound (`socks_port`, 0 for WS).
#[derive(Clone, Debug, PartialEq)]
pub struct WsVariant {
    pub outbound_id: String,
    pub path: String,
    pub loopback_port: u16,
    pub socks_port: u16,
    pub allowed_users: Vec<String>,
}

/// An inbound fronted by the Xray path-demux front. WS inbounds are
/// fronted only when variants exist (else sing-box owns the port);
/// XHTTP inbounds are always fronted (sing-box has no XHTTP
/// transport, so the front + loopback Xray inbounds + sing-box
/// SOCKS auth is the only path). `socks_base_port` is the sing-box
/// SOCKS inbound for XHTTP base traffic (0 for WS).
#[derive(Clone, Debug, PartialEq)]
pub struct WsFront {
    pub inbound_id: String,
    pub kind: String, // "ws" | "xhttp"
    pub base_loopback_port: u16,
    pub socks_base_port: u16,
    pub variants: Vec<WsVariant>,
}

pub fn socks_tag(inbound_id: &str) -> String {
    format!("in-{}-socks", inbound_id)
}
pub fn variant_socks_tag(inbound_id: &str, outbound_id: &str) -> String {
    format!("in-{}-v-{}-socks", inbound_id, util::slug(outbound_id))
}
pub fn shadowtls_ss_tag(inbound_id: &str) -> String {
    format!("in-{}-ss", inbound_id)
}

/// Deterministic loopback allocations (19400+, skipping reserved /
/// inbound / helper ports): front plans + ShadowTLS detour SS ports,
/// allocated in inbound order so generate(), the front config and
/// the port map always agree.
pub fn plan_loopbacks(state: &State) -> (Vec<WsFront>, Vec<(String, u16)>) {
    let mut reserved: Vec<u16> = state.inbounds.iter().map(|i| i.port).collect();
    reserved.extend(state.known_reserved_ports().iter().map(|(p, _)| *p));
    reserved.push(CLASH_API_PORT);
    reserved.push(XRAY_STATS_PORT);
    let mut next: u32 = 19400;
    let mut alloc = |reserved: &Vec<u16>| -> u16 {
        loop {
            let p = next as u16;
            next += 1;
            if next > 19999 {
                return 0;
            }
            if !reserved.contains(&p) {
                return p;
            }
        }
    };
    let mut fronts = Vec::new();
    let mut shadowtls_ports: Vec<(String, u16)> = Vec::new();
    for inbound in state.inbounds.iter().filter(|i| i.enabled) {
        if inbound.is_shadowtls() {
            let port = alloc(&reserved);
            if port != 0 {
                reserved.push(port);
                shadowtls_ports.push((inbound.id.clone(), port));
            }
            continue;
        }
        if !inbound.has_path_variants() {
            continue;
        }
        // Union of attached outbounds across active users, stable order.
        let mut member_ids: Vec<String> = Vec::new();
        for user in state.users.iter().filter(|u| u.active()) {
            for o in state.effective_routing(user, inbound).members {
                if !member_ids.contains(&o.id) {
                    member_ids.push(o.id.clone());
                }
            }
        }
        let is_xhttp = inbound.is_xhttp();
        let mut variants = Vec::new();
        for oid in &member_ids {
            let Some(path) = inbound.variant_path(oid) else { continue };
            let allowed_users: Vec<String> = state
                .users
                .iter()
                .filter(|u| u.active())
                .filter(|u| {
                    state
                        .effective_routing(u, inbound)
                        .members
                        .iter()
                        .any(|o| &o.id == oid)
                })
                .map(|u| u.name.clone())
                .collect();
            if allowed_users.is_empty() {
                continue;
            }
            let port = alloc(&reserved);
            if port == 0 {
                continue;
            }
            reserved.push(port);
            let socks_port = if is_xhttp {
                let sp = alloc(&reserved);
                if sp == 0 {
                    continue;
                }
                reserved.push(sp);
                sp
            } else {
                0
            };
            variants.push(WsVariant {
                outbound_id: oid.clone(),
                path,
                loopback_port: port,
                socks_port,
                allowed_users,
            });
        }
        if variants.is_empty() && !is_xhttp {
            continue;
        }
        let base_port = alloc(&reserved);
        if base_port == 0 {
            continue;
        }
        reserved.push(base_port);
        let socks_base_port = if is_xhttp {
            let sp = alloc(&reserved);
            if sp == 0 {
                continue;
            }
            reserved.push(sp);
            sp
        } else {
            0
        };
        fronts.push(WsFront {
            inbound_id: inbound.id.clone(),
            kind: if is_xhttp { "xhttp".to_string() } else { "ws".to_string() },
            base_loopback_port: base_port,
            socks_base_port,
            variants,
        });
    }
    (fronts, shadowtls_ports)
}

pub fn front_plan(state: &State) -> Vec<WsFront> {
    plan_loopbacks(state).0
}

/// Compat alias (pre-0.3.0 name).
pub fn ws_front_plan(state: &State) -> Vec<WsFront> {
    front_plan(state)
}

/// Loopback Shadowsocks detour port per enabled ShadowTLS inbound.
pub fn shadowtls_ss_ports(state: &State) -> Vec<(String, u16)> {
    plan_loopbacks(state).1
}

pub fn front_needed(state: &State) -> bool {
    !front_plan(state).is_empty()
}

/// Compat alias (pre-0.3.0 name); the front now also owns XHTTP.
pub fn wsfront_needed(state: &State) -> bool {
    front_needed(state)
}

/// Xray front config: one VLESS/VMess TCP+TLS inbound per fronted
/// WS/XHTTP inbound, ALPN http/1.1, path fallbacks to loopback
/// inbounds (sing-box WS, or Xray XHTTP for vless-xhttp). Unknown
/// path has no fallback and is rejected. XHTTP loopback inbounds
/// carry the real users (same UUID, email = user name for stats)
/// and exit through per-(target,user) SOCKS outbounds into sing-box
/// SOCKS inbounds, where auth_user routing applies the attachment
/// (base) or exactly one outbound (variant). A stats API inbound
/// (loopback dokodemo-door, XRAY_STATS_PORT) feeds usage counting.
/// None when no front is needed. Cert files are the inbound's own
/// (pcs pin and cloudflared No-TLS-Verify keep working unchanged).
///
/// XHTTP mode note: fallback path matching is exact, and packet-up
/// appends a session id to the path, so packet-up cannot traverse
/// the front (verified live 2026-12-29); links use mode=auto
/// (stream-up over http/1.1), CF twins mode=stream-up.
pub fn front_config(state: &State) -> Option<J> {
    let fronts = front_plan(state);
    if fronts.is_empty() {
        return None;
    }
    let mut inbounds: Vec<J> = vec![obj(vec![
        ("tag", s("api")),
        ("listen", s("127.0.0.1")),
        ("port", n(XRAY_STATS_PORT as i64)),
        ("protocol", s("dokodemo-door")),
        ("settings", obj(vec![("address", s("127.0.0.1"))])),
    ])];
    let mut outbounds: Vec<J> = vec![obj(vec![
        ("tag", s("direct")),
        ("protocol", s("freedom")),
    ])];
    let mut rules: Vec<J> = vec![obj(vec![
        ("type", s("field")),
        ("inboundTag", arr(vec![s("api")])),
        ("outboundTag", s("api")),
    ])];
    for front in &fronts {
        let inbound = state.find_inbound(&front.inbound_id)?;
        let base_path = if inbound.path.is_empty() {
            if front.kind == "xhttp" { "/xhttp".to_string() } else { "/".to_string() }
        } else {
            inbound.path.clone()
        };
        // Xray fallback path matching is exact, query included: a WS
        // client with early data enabled requests `<path>?ed=2048`
        // (common through Cloudflare) and would match no fallback.
        // Cover the bare path plus the usual early-data sizes.
        let mut fallbacks: Vec<J> = Vec::new();
        let mut add_fallback = |path: &str, dest: u16, fallbacks: &mut Vec<J>| {
            for suffix in ["", "?ed=256", "?ed=512", "?ed=1024", "?ed=2048", "?ed=4096", "?ed=8192"] {
                fallbacks.push(obj(vec![
                    ("path", s(&format!("{}{}", path, suffix))),
                    ("dest", n(dest as i64)),
                    ("xver", n(0)),
                ]));
            }
        };
        add_fallback(&base_path, front.base_loopback_port, &mut fallbacks);
        for v in &front.variants {
            add_fallback(&v.path, v.loopback_port, &mut fallbacks);
        }
        let protocol = if inbound.protocol == "vmess-ws" { "vmess" } else { "vless" };
        // Dummy client: valid paths fall back before auth; anything
        // else must fail auth, never reach an outbound.
        let mut settings: Vec<(&str, J)> = vec![
            (
                "clients",
                arr(vec![obj(vec![
                    ("id", s("00000000-0000-4000-8000-000000000000")),
                    ("alterId", n(0)),
                ])]),
            ),
            ("fallbacks", arr(fallbacks)),
        ];
        if protocol == "vless" {
            settings.push(("decryption", s("none")));
        }
        inbounds.push(obj(vec![
            ("tag", s(&format!("front-{}", inbound.id))),
            ("listen", s("0.0.0.0")),
            ("port", n(inbound.port as i64)),
            ("protocol", s(protocol)),
            ("settings", obj(settings)),
            (
                "streamSettings",
                obj(vec![
                    ("network", s("tcp")),
                    ("security", s("tls")),
                    (
                        "tlsSettings",
                        obj(vec![
                            ("alpn", arr(vec![s("http/1.1")])),
                            (
                                "certificates",
                                arr(vec![obj(vec![
                                    (
                                        "certificateFile",
                                        s(&cert_path(&inbound.id).to_string_lossy()),
                                    ),
                                    ("keyFile", s(&key_path(&inbound.id).to_string_lossy())),
                                ])]),
                            ),
                        ]),
                    ),
                ]),
            ),
        ]));
        if front.kind == "xhttp" {
            // Loopback XHTTP inbounds (base + variants) with real
            // users; each exits via SOCKS into sing-box for routing.
            let mode = {
                let m = inbound.extra.get_str("mode");
                if m.is_empty() { "auto" } else { m }
            };
            let mut targets: Vec<(String, u16, String, u16, Option<&Vec<String>>)> = vec![(
                format!("xh-{}-base", inbound.id),
                front.base_loopback_port,
                base_path.clone(),
                front.socks_base_port,
                None,
            )];
            for v in &front.variants {
                targets.push((
                    format!("xh-{}-v-{}", inbound.id, util::slug(&v.outbound_id)),
                    v.loopback_port,
                    v.path.clone(),
                    v.socks_port,
                    Some(&v.allowed_users),
                ));
            }
            for (tag, port, path, socks_port, allowed) in targets {
                let clients: Vec<J> = state
                    .users
                    .iter()
                    .filter(|u| u.active())
                    .filter(|u| allowed.map(|a| a.contains(&u.name)).unwrap_or(true))
                    .filter(|u| !state.effective_routing(u, inbound).members.is_empty())
                    .map(|u| {
                        obj(vec![
                            ("id", s(&u.uuid)),
                            ("email", s(&u.name)),
                            ("level", n(0)),
                        ])
                    })
                    .collect();
                inbounds.push(obj(vec![
                    ("tag", s(&tag)),
                    ("listen", s("127.0.0.1")),
                    ("port", n(port as i64)),
                    ("protocol", s("vless")),
                    (
                        "settings",
                        obj(vec![
                            ("clients", arr(clients)),
                            ("decryption", s("none")),
                        ]),
                    ),
                    (
                        "streamSettings",
                        obj(vec![
                            ("network", s("xhttp")),
                            ("security", s("none")),
                            (
                                "xhttpSettings",
                                obj(vec![("path", s(&path)), ("mode", s(mode))]),
                            ),
                        ]),
                    ),
                ]));
                // One SOCKS outbound per user (sing-box auth_user is
                // the routing identity) + a routing rule per user.
                for u in state
                    .users
                    .iter()
                    .filter(|u| u.active())
                    .filter(|u| allowed.map(|a| a.contains(&u.name)).unwrap_or(true))
                {
                    let otag = format!("{}-to-{}", tag, util::slug(&u.id));
                    outbounds.push(obj(vec![
                        ("tag", s(&otag)),
                        ("protocol", s("socks")),
                        (
                            "settings",
                            obj(vec![(
                                "servers",
                                arr(vec![obj(vec![
                                    ("address", s("127.0.0.1")),
                                    ("port", n(socks_port as i64)),
                                    (
                                        "users",
                                        arr(vec![obj(vec![
                                            ("user", s(&u.name)),
                                            ("pass", s(&u.uuid)),
                                        ])]),
                                    ),
                                ])]),
                            )]),
                        ),
                    ]));
                    rules.push(obj(vec![
                        ("type", s("field")),
                        ("inboundTag", arr(vec![s(&tag)])),
                        ("user", arr(vec![s(&u.name)])),
                        ("outboundTag", s(&otag)),
                    ]));
                }
                // Fail-closed catch for the loopback inbound: any
                // user without a rule above is blocked, never direct.
                rules.push(obj(vec![
                    ("type", s("field")),
                    ("inboundTag", arr(vec![s(&tag)])),
                    ("outboundTag", s("block")),
                ]));
            }
        }
    }
    outbounds.push(obj(vec![
        ("tag", s("block")),
        ("protocol", s("blackhole")),
    ]));
    Some(obj(vec![
        ("log", obj(vec![("loglevel", s("warning"))])),
        ("stats", obj(vec![])),
        (
            "api",
            obj(vec![
                ("tag", s("api")),
                ("services", arr(vec![s("StatsService")])),
            ]),
        ),
        (
            "policy",
            obj(vec![
                (
                    "levels",
                    obj(vec![(
                        "0",
                        obj(vec![
                            ("statsUserUplink", b(true)),
                            ("statsUserDownlink", b(true)),
                        ]),
                    )]),
                ),
                (
                    "system",
                    obj(vec![
                        ("statsInboundUplink", b(true)),
                        ("statsInboundDownlink", b(true)),
                    ]),
                ),
            ]),
        ),
        ("inbounds", arr(inbounds)),
        ("outbounds", arr(outbounds)),
        ("routing", obj(vec![("rules", arr(rules))])),
    ]))
}

/// Compat alias (pre-0.3.0 name).
pub fn wsfront_config(state: &State) -> Option<J> {
    front_config(state)
}

pub fn config_path() -> PathBuf {
    util::home_dir().join("etc").join("sing-box.json")
}
pub fn cert_path(inbound_id: &str) -> PathBuf {
    util::home_dir()
        .join("etc")
        .join("certs")
        .join(format!("{}.crt", util::slug(inbound_id)))
}
pub fn key_path(inbound_id: &str) -> PathBuf {
    util::home_dir()
        .join("etc")
        .join("certs")
        .join(format!("{}.key", util::slug(inbound_id)))
}

/// Deterministic local SOCKS port for helper-backed outbounds.
/// Must match helpers::socks_port exactly: tor 9050+n, psiphon
/// 18081+n (n = same-kind index), awg/openvpn/xray base+overall idx,
/// extra.socks_port overrides any kind.
pub fn helper_socks_port(state: &State, outbound: &Outbound) -> Option<u16> {
    let base: u16 = match outbound.kind.as_str() {
        "awg" => 19100,
        "openvpn" => 19200,
        "xray" => 19300,
        "tor" => TOR_SOCKS_PORT,
        "psiphon" => PSIPHON_SOCKS_PORT,
        _ => return None,
    };
    let override_port = outbound.extra.get_i64("socks_port");
    if override_port > 0 && override_port <= 65535 {
        return Some(override_port as u16);
    }
    let idx = if matches!(outbound.kind.as_str(), "tor" | "psiphon") {
        state
            .outbounds
            .iter()
            .filter(|o| o.kind == outbound.kind)
            .position(|o| o.id == outbound.id)
            .unwrap_or(0)
    } else {
        state
            .outbounds
            .iter()
            .position(|o| o.id == outbound.id)
            .unwrap_or(0)
    };
    if idx > 90 {
        return None;
    }
    Some(base + idx as u16)
}

pub fn find_sing_box() -> Option<PathBuf> {
    let local = util::home_dir().join("bin").join("sing-box");
    if local.is_file() {
        return Some(local);
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if dir.is_empty() {
                continue;
            }
            let candidate = PathBuf::from(dir).join("sing-box");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if dir.is_empty() {
                continue;
            }
            let candidate = PathBuf::from(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// SHA-256 fingerprint (lowercase hex) of the first certificate in a PEM.
pub fn cert_fingerprint(pem: &str) -> Option<String> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let line = line.trim();
        if line.contains("BEGIN CERTIFICATE") {
            inside = true;
            continue;
        }
        if line.contains("END CERTIFICATE") {
            break;
        }
        if inside {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return None;
    }
    let der = util::b64_decode(&b64).ok()?;
    Some(util::sha256_hex(&der))
}

/// Colon-separated uppercase form (Clash `fingerprint:` style).
pub fn fingerprint_colon(hex: &str) -> String {
    hex.chars()
        .collect::<Vec<char>>()
        .chunks(2)
        .map(|c| c.iter().collect::<String>().to_uppercase())
        .collect::<Vec<String>>()
        .join(":")
}

fn effective_sni(state: &State, inbound: &Inbound) -> String {
    if inbound.protocol == "vless-reality" {
        // Never hostname/127.0.0.1/empty in the generated config.
        let banned = [
            state.settings.host.as_str(),
            state.public_host.as_str(),
            inbound.host.as_str(),
        ];
        if valid_front_domain(&inbound.sni, &banned) {
            return inbound.sni.clone();
        }
        return DEFAULT_FRONT_SNI.to_string();
    }
    let usable = |s: &str| !s.is_empty() && s != "127.0.0.1" && s != "localhost";
    if usable(&inbound.sni) {
        inbound.sni.clone()
    } else if usable(&state.settings.sni) {
        state.settings.sni.clone()
    } else if usable(&inbound.host) {
        inbound.host.clone()
    } else {
        DEFAULT_FRONT_SNI.to_string()
    }
}

/// Create missing reality keys / TLS certs in-place and materialize cert
/// files. Returns human-readable errors (empty = all good); generation
/// still proceeds for everything that could be prepared.
pub fn prepare(state: &mut State) -> Vec<String> {
    let mut errors = Vec::new();
    let _ = util::ensure_dirs();
    // Reality SNI / MTProto secret self-heal on every sync.
    state.heal_inbounds();
    // Random WS variant paths: generate/prune + persist with the sync.
    state.heal_variant_paths();

    for idx in 0..state.inbounds.len() {
        if !state.inbounds[idx].enabled {
            continue;
        }
        let protocol = state.inbounds[idx].protocol.clone();
        let name = state.inbounds[idx].name.clone();

        if protocol == "vless-reality"
            && state.inbounds[idx].extra.get_str("reality_private").is_empty()
        {
            match generate_reality_keypair() {
                Ok((private, public)) => {
                    let extra = &mut state.inbounds[idx].extra;
                    extra.set("reality_private", s(&private));
                    extra.set("reality_public", s(&public));
                    if extra.get_str("short_id").is_empty() {
                        let sid = util::rand_hex(4);
                        extra.set("short_id", s(&sid));
                    }
                }
                Err(e) => errors.push(format!(
                    "inbound '{}': cannot generate reality keypair: {}",
                    name, e
                )),
            }
        }

        if state.inbounds[idx].needs_tls() {
            if state.inbounds[idx].cert_pem.trim().is_empty()
                || state.inbounds[idx].cert_key_pem.trim().is_empty()
            {
                let cn = {
                    let sni = effective_sni(state, &state.inbounds[idx]);
                    if sni.is_empty() { "acheron".to_string() } else { sni }
                };
                match generate_self_signed(&state.inbounds[idx].id.clone(), &cn) {
                    Ok((cert, key)) => {
                        state.inbounds[idx].cert_pem = cert;
                        state.inbounds[idx].cert_key_pem = key;
                    }
                    Err(e) => errors.push(format!(
                        "inbound '{}': cannot generate TLS certificate: {}",
                        name, e
                    )),
                }
            }
            if !state.inbounds[idx].cert_pem.trim().is_empty() {
                if let Some(fp) = cert_fingerprint(&state.inbounds[idx].cert_pem) {
                    state.inbounds[idx].cert_fingerprint = fp;
                }
                // Materialize files the generated config points at.
                let id = state.inbounds[idx].id.clone();
                if let Err(e) =
                    util::write_atomic(&cert_path(&id), &state.inbounds[idx].cert_pem)
                {
                    errors.push(format!("inbound '{}': {}", name, e));
                }
                if let Err(e) =
                    util::write_atomic(&key_path(&id), &state.inbounds[idx].cert_key_pem)
                {
                    errors.push(format!("inbound '{}': {}", name, e));
                }
            }
        }
    }
    errors
}

fn generate_reality_keypair() -> Result<(String, String), String> {
    let bin = find_sing_box().ok_or_else(|| {
        "sing-box binary not found (expected $ACH_HOME/bin/sing-box or on PATH); \
         install the helper first"
            .to_string()
    })?;
    let output = Command::new(&bin)
        .args(["generate", "reality-keypair"])
        .output()
        .map_err(|e| format!("running {} failed: {}", bin.display(), e))?;
    if !output.status.success() {
        return Err(format!(
            "sing-box generate reality-keypair failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut private = String::new();
    let mut public = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("PrivateKey:") {
            private = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PublicKey:") {
            public = v.trim().to_string();
        }
    }
    if private.is_empty() || public.is_empty() {
        return Err(format!(
            "could not parse reality keypair output: {}",
            text.trim()
        ));
    }
    Ok((private, public))
}

fn generate_self_signed(inbound_id: &str, cn: &str) -> Result<(String, String), String> {
    let openssl = find_on_path("openssl").ok_or_else(|| {
        "openssl CLI not found on PATH; provide cert_pem/cert_key_pem manually".to_string()
    })?;
    let _ = util::ensure_dirs();
    let cert_file = cert_path(inbound_id);
    let key_file = key_path(inbound_id);
    let san = if util::valid_host(cn) && cn.chars().all(|c| c.is_ascii_digit() || c == '.') {
        format!("subjectAltName=IP:{}", cn)
    } else if util::valid_host(cn) {
        format!("subjectAltName=DNS:{}", cn)
    } else {
        "subjectAltName=DNS:localhost".to_string()
    };
    let cn_safe: String = cn
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let cn_safe = if cn_safe.is_empty() { "acheron".to_string() } else { cn_safe };
    let output = Command::new(&openssl)
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
        ])
        .arg(&key_file)
        .arg("-out")
        .arg(&cert_file)
        .args(["-days", "3650", "-nodes", "-subj"])
        .arg(format!("/CN={}", cn_safe))
        .arg("-addext")
        .arg(san)
        .output()
        .map_err(|e| format!("running openssl failed: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "openssl failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let cert = std::fs::read_to_string(&cert_file)
        .map_err(|e| format!("reading generated cert failed: {}", e))?;
    let key = std::fs::read_to_string(&key_file)
        .map_err(|e| format!("reading generated key failed: {}", e))?;
    Ok((cert, key))
}

/// Non-fatal problems a human should see (also included in sync report).
pub fn config_warnings(state: &State) -> Vec<String> {
    let mut warnings = Vec::new();
    for i in state.inbounds.iter().filter(|i| i.enabled) {
        if i.protocol == "vless-reality" && i.extra.get_str("reality_private").is_empty() {
            warnings.push(format!(
                "inbound '{}' has no reality keys yet (sync generates them if sing-box is present)",
                i.name
            ));
        }
        if i.is_xhttp() && i.extra.get_str("mode") == "packet-up" {
            warnings.push(format!(
                "inbound '{}' xhttp mode packet-up cannot traverse the path-demux front (exact path matching); use auto/stream-up",
                i.name
            ));
        }
        if i.needs_tls() && i.cert_pem.trim().is_empty() {
            warnings.push(format!(
                "inbound '{}' has no TLS certificate yet (sync generates one if openssl is present)",
                i.name
            ));
        }
    }
    for o in state.outbounds.iter().filter(|o| o.enabled) {
        match o.kind.as_str() {
            "wireguard" | "warp" if o.wg_profiles().is_empty() => {
                warnings.push(format!(
                    "outbound '{}' ({}) has no WireGuard profile; it will block traffic",
                    o.name, o.kind
                ));
            }
            "socks" | "http" if o.host.is_empty() || o.port == 0 => {
                warnings.push(format!(
                    "outbound '{}' ({}) has no host/port; it will block traffic",
                    o.name, o.kind
                ));
            }
            _ => {}
        }
    }
    let mut check_attached = |what: &str, name: &str, attached: &[String]| {
        if !attached.is_empty() && state.attached_outbounds(attached).is_empty() {
            warnings.push(format!(
                "{} '{}' has no enabled attached outbounds; it will block traffic (fail-closed)",
                what, name
            ));
        }
    };
    for u in &state.users {
        check_attached("user", &u.name, &u.outbounds);
    }
    for i in &state.inbounds {
        check_attached("inbound", &i.name, &i.outbounds);
    }
    warnings
}

// ---- config generation ----

/// Inbound user entries: one per active user, own UUID. Attachment
/// with no enabled members => no entry (fail-closed).
fn users_json(state: &State, inbound: &Inbound) -> Vec<J> {
    users_json_filtered(state, inbound, None)
}

/// `allowed` restricts to those user names (WS variant inbounds).
fn users_json_filtered(state: &State, inbound: &Inbound, allowed: Option<&[String]>) -> Vec<J> {
    let mut out = Vec::new();
    for u in state
        .users
        .iter()
        .filter(|u| u.active())
        .filter(|u| allowed.map(|a| a.contains(&u.name)).unwrap_or(true))
    {
        if state.effective_routing(u, inbound).members.is_empty() {
            continue;
        }
        let (name, cred) = (u.name.clone(), u.uuid.clone());
        out.push(match inbound.protocol.as_str() {
            "vless-reality" => {
                let flow = {
                    let f = inbound.extra.get_str("flow");
                    if !f.is_empty() { f.to_string() } else { state.settings.flow.clone() }
                };
                if flow.is_empty() {
                    obj(vec![("name", s(&name)), ("uuid", s(&cred))])
                } else {
                    obj(vec![("name", s(&name)), ("uuid", s(&cred)), ("flow", s(&flow))])
                }
            }
            "vless-ws" | "vless-grpc" | "vless-xhttp" => {
                obj(vec![("name", s(&name)), ("uuid", s(&cred))])
            }
            "vmess-ws" | "vmess-tcp" => obj(vec![
                ("name", s(&name)), ("uuid", s(&cred)), ("alterId", n(0)),
            ]),
            "tuic" => obj(vec![
                ("name", s(&name)), ("uuid", s(&cred)), ("password", s(&cred)),
            ]),
            _ => obj(vec![("name", s(&name)), ("password", s(&cred))]),
        });
    }
    if out.is_empty() && matches!(inbound.protocol.as_str(), "shadowtls" | "shadowsocks") {
        // sing-box refuses to start these inbounds with zero users
        // ("missing users"/"missing password"), which would take the
        // whole core down when the last user expires. A dummy user
        // with an unguessable password keeps the port owned and
        // fail-closed: no route rule matches its auth_user.
        out.push(obj(vec![
            ("name", s("acheron-disabled")),
            (
                "password",
                s(&util::sha256_hex(
                    format!("acheron-disabled:{}", inbound.id).as_bytes(),
                )),
            ),
        ]));
    }
    out
}

fn tls_inbound_json(state: &State, inbound: &Inbound) -> J {
    let mut pairs: Vec<(&str, J)> = vec![
        ("enabled", b(true)),
        ("server_name", s(&effective_sni(state, inbound))),
        (
            "certificate_path",
            s(&cert_path(&inbound.id).to_string_lossy()),
        ),
        ("key_path", s(&key_path(&inbound.id).to_string_lossy())),
    ];
    if matches!(inbound.protocol.as_str(), "hysteria2" | "tuic") {
        pairs.push(("alpn", arr(vec![s("h3")])));
    }
    obj(pairs)
}

fn inbound_json(state: &State, inbound: &Inbound) -> J {
    let typ = match inbound.protocol.as_str() {
        "vless-reality" | "vless-ws" | "vless-grpc" | "vless-xhttp" => "vless",
        "vmess-ws" | "vmess-tcp" => "vmess",
        "shadowsocks" => "shadowsocks",
        other => other, // trojan | shadowtls | anytls | hysteria2 | tuic
    };
    let mut pairs: Vec<(&str, J)> = vec![
        ("type", s(typ)),
        ("tag", s(&inbound_tag(&inbound.id))),
        ("listen", s("::")),
        ("listen_port", n(inbound.port as i64)),
    ];
    if inbound.protocol == "shadowsocks" {
        let method = {
            let m = inbound.extra.get_str("method");
            // aes-256-gcm accepts the user uuid as password; SS2022 methods
            // require base64 keys, so they are opt-in via extra.method.
            if m.is_empty() { "aes-256-gcm" } else { m }
        };
        pairs.push(("method", s(method)));
    }
    pairs.push(("users", arr(users_json(state, inbound))));

    match inbound.protocol.as_str() {
        "vless-reality" => {
            let sni = effective_sni(state, inbound);
            let short_id = inbound.extra.get_str("short_id");
            pairs.push((
                "tls",
                obj(vec![
                    ("enabled", b(true)),
                    ("server_name", s(&sni)),
                    (
                        "reality",
                        obj(vec![
                            ("enabled", b(true)),
                            (
                                "handshake",
                                obj(vec![("server", s(&sni)), ("server_port", n(443))]),
                            ),
                            ("private_key", s(inbound.extra.get_str("reality_private"))),
                            (
                                "short_id",
                                if short_id.is_empty() {
                                    arr(vec![])
                                } else {
                                    arr(vec![s(short_id)])
                                },
                            ),
                        ]),
                    ),
                ]),
            ));
        }
        "vless-ws" | "vmess-ws" => {
            let path = if inbound.path.is_empty() { "/" } else { &inbound.path };
            pairs.push(("transport", ws_transport_json(path)));
            pairs.push(("tls", tls_inbound_json(state, inbound)));
        }
        "vless-grpc" => {
            let service = if inbound.service_name.is_empty() {
                "grpc"
            } else {
                &inbound.service_name
            };
            pairs.push((
                "transport",
                obj(vec![("type", s("grpc")), ("service_name", s(service))]),
            ));
            pairs.push(("tls", tls_inbound_json(state, inbound)));
        }
        "vmess-tcp" => {}
        "hysteria2" => {
            let obfs = inbound.extra.get_str("obfs_password");
            if !obfs.is_empty() {
                pairs.push((
                    "obfs",
                    obj(vec![("type", s("salamander")), ("password", s(obfs))]),
                ));
            }
            pairs.push(("tls", tls_inbound_json(state, inbound)));
        }
        "tuic" => {
            let cc = {
                let v = inbound.extra.get_str("congestion_control");
                if v.is_empty() { "bbr" } else { v }
            };
            pairs.push(("congestion_control", s(cc)));
            pairs.push(("tls", tls_inbound_json(state, inbound)));
        }
        "shadowtls" => {
            // v3 handshake fronts a real site; detour to the loopback
            // Shadowsocks inbound that carries user auth + routing.
            let handshake_server = {
                let banned = [
                    state.settings.host.as_str(),
                    state.public_host.as_str(),
                    inbound.host.as_str(),
                ];
                if valid_front_domain(&inbound.sni, &banned) {
                    inbound.sni.clone()
                } else {
                    DEFAULT_FRONT_SNI.to_string()
                }
            };
            let handshake_port = {
                let v = inbound.extra.get_i64("handshake_port");
                if (1..=65535).contains(&v) { v } else { 443 }
            };
            pairs.push(("version", n(3)));
            pairs.push((
                "handshake",
                obj(vec![
                    ("server", s(&handshake_server)),
                    ("server_port", n(handshake_port)),
                ]),
            ));
            pairs.push(("detour", s(&shadowtls_ss_tag(&inbound.id))));
        }
        _ => {
            // trojan | anytls
            pairs.push(("tls", tls_inbound_json(state, inbound)));
        }
    }
    obj(pairs)
}

/// Server WS transport. No Host header is declared: direct clients
/// send the inbound host, cloudflared forwards the tunnel hostname
/// as Host — neither may gate the handshake (path + UUID do).
/// Early data is accepted so `?ed=<n>` clients work on both hops.
fn ws_transport_json(path: &str) -> J {
    obj(vec![
        ("type", s("ws")),
        ("path", s(path)),
        ("max_early_data", n(8192)),
        ("early_data_header_name", s("Sec-WebSocket-Protocol")),
    ])
}

/// Plain-HTTP loopback WS inbound behind the Xray front (base or
/// variant). TLS is terminated by the front with the inbound's cert.
fn ws_loopback_json(
    state: &State,
    inbound: &Inbound,
    tag: &str,
    port: u16,
    path: &str,
    allowed: Option<&[String]>,
) -> J {
    let typ = if inbound.protocol == "vmess-ws" { "vmess" } else { "vless" };
    obj(vec![
        ("type", s(typ)),
        ("tag", s(tag)),
        ("listen", s("127.0.0.1")),
        ("listen_port", n(port as i64)),
        ("users", arr(users_json_filtered(state, inbound, allowed))),
        ("transport", ws_transport_json(path)),
    ])
}

/// Loopback SOCKS inbound receiving XHTTP traffic from the Xray
/// front; username = user name, password = user UUID, so sing-box
/// auth_user routing applies exactly as for native inbounds.
fn socks_loopback_json(
    state: &State,
    inbound: &Inbound,
    tag: &str,
    port: u16,
    allowed: Option<&[String]>,
) -> J {
    let users: Vec<J> = state
        .users
        .iter()
        .filter(|u| u.active())
        .filter(|u| allowed.map(|a| a.contains(&u.name)).unwrap_or(true))
        .filter(|u| !state.effective_routing(u, inbound).members.is_empty())
        .map(|u| obj(vec![("username", s(&u.name)), ("password", s(&u.uuid))]))
        .collect();
    obj(vec![
        ("type", s("socks")),
        ("tag", s(tag)),
        ("listen", s("127.0.0.1")),
        ("listen_port", n(port as i64)),
        ("users", arr(users)),
    ])
}

/// Loopback Shadowsocks inbound behind a ShadowTLS detour.
fn shadowtls_ss_json(state: &State, inbound: &Inbound, port: u16) -> J {
    let method = {
        let m = inbound.extra.get_str("method");
        if m.is_empty() { "aes-256-gcm" } else { m }
    };
    obj(vec![
        ("type", s("shadowsocks")),
        ("tag", s(&shadowtls_ss_tag(&inbound.id))),
        ("listen", s("127.0.0.1")),
        ("listen_port", n(port as i64)),
        ("method", s(method)),
        ("users", arr(users_json(state, inbound))),
    ])
}

struct WgPeer {
    address: String,
    port: u16,
    public_key: String,
    preshared_key: String,
    allowed_ips: Vec<String>,
    keepalive: i64,
}

struct WgConfig {
    private_key: String,
    addresses: Vec<String>,
    mtu: i64,
    peers: Vec<WgPeer>,
}

fn parse_wg_config(text: &str) -> Result<WgConfig, String> {
    let mut cfg = WgConfig {
        private_key: String::new(),
        addresses: Vec::new(),
        mtu: 0,
        peers: Vec::new(),
    };
    let mut section = "";
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            section = if line.eq_ignore_ascii_case("[interface]") {
                "interface"
            } else if line.eq_ignore_ascii_case("[peer]") {
                cfg.peers.push(WgPeer {
                    address: String::new(),
                    port: 0,
                    public_key: String::new(),
                    preshared_key: String::new(),
                    allowed_ips: Vec::new(),
                    keepalive: 0,
                });
                "peer"
            } else {
                ""
            };
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim().to_lowercase(), v.trim()),
            None => continue,
        };
        match (section, key.as_str()) {
            ("interface", "privatekey") => cfg.private_key = value.to_string(),
            ("interface", "address") => {
                cfg.addresses = value
                    .split(',')
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect()
            }
            ("interface", "mtu") => cfg.mtu = value.parse().unwrap_or(0),
            ("peer", "publickey") => {
                if let Some(p) = cfg.peers.last_mut() {
                    p.public_key = value.to_string();
                }
            }
            ("peer", "presharedkey") => {
                if let Some(p) = cfg.peers.last_mut() {
                    p.preshared_key = value.to_string();
                }
            }
            ("peer", "allowedips") => {
                if let Some(p) = cfg.peers.last_mut() {
                    p.allowed_ips = value
                        .split(',')
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .collect();
                }
            }
            ("peer", "endpoint") => {
                if let Some(p) = cfg.peers.last_mut() {
                    if let Some((host, port)) = value.rsplit_once(':') {
                        p.address = host.trim_matches(|c| c == '[' || c == ']').to_string();
                        p.port = port.trim().parse().unwrap_or(0);
                    } else {
                        p.address = value.to_string();
                    }
                }
            }
            ("peer", "persistentkeepalive") => {
                if let Some(p) = cfg.peers.last_mut() {
                    p.keepalive = value.parse().unwrap_or(0);
                }
            }
            _ => {}
        }
    }
    if cfg.private_key.is_empty() {
        return Err("wireguard config has no PrivateKey".to_string());
    }
    if cfg.peers.is_empty() || cfg.peers.iter().any(|p| p.public_key.is_empty()) {
        return Err("wireguard config has no complete [Peer]".to_string());
    }
    if cfg.addresses.is_empty() {
        cfg.addresses = vec!["172.16.0.2/32".to_string()];
    }
    Ok(cfg)
}

fn wg_endpoint_json(tag: &str, cfg: &WgConfig) -> J {
    let peers: Vec<J> = cfg
        .peers
        .iter()
        .map(|p| {
            let mut pairs: Vec<(&str, J)> = vec![
                ("address", s(&p.address)),
                ("port", n(p.port as i64)),
                ("public_key", s(&p.public_key)),
            ];
            if !p.preshared_key.is_empty() {
                pairs.push(("pre_shared_key", s(&p.preshared_key)));
            }
            let allowed = if p.allowed_ips.is_empty() {
                vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
            } else {
                p.allowed_ips.clone()
            };
            pairs.push((
                "allowed_ips",
                arr(allowed.iter().map(|a| s(a)).collect()),
            ));
            if p.keepalive > 0 {
                pairs.push(("persistent_keepalive_interval", n(p.keepalive)));
            }
            obj(pairs)
        })
        .collect();
    let mut pairs: Vec<(&str, J)> = vec![
        ("type", s("wireguard")),
        ("tag", s(tag)),
        (
            "address",
            arr(cfg.addresses.iter().map(|a| s(a)).collect()),
        ),
        ("private_key", s(&cfg.private_key)),
        ("peers", arr(peers)),
    ];
    if cfg.mtu > 0 {
        pairs.push(("mtu", n(cfg.mtu)));
    }
    obj(pairs)
}

fn block_outbound(tag: &str) -> J {
    obj(vec![("type", s("block")), ("tag", s(tag))])
}

fn socks_outbound(tag: &str, port: u16) -> J {
    obj(vec![
        ("type", s("socks")),
        ("tag", s(tag)),
        ("server", s("127.0.0.1")),
        ("server_port", n(port as i64)),
        ("version", s("5")),
    ])
}

/// Returns (outbounds, endpoints) contributed by one outbound definition.
fn outbound_json(state: &State, outbound: &Outbound) -> (Vec<J>, Vec<J>) {
    let tag = outbound_tag(&outbound.id);
    if !outbound.enabled {
        return (vec![block_outbound(&tag)], Vec::new());
    }
    match outbound.kind.as_str() {
        "direct" => (vec![obj(vec![("type", s("direct")), ("tag", s(&tag))])], Vec::new()),
        "socks" | "http" => {
            if outbound.host.is_empty() || outbound.port == 0 {
                return (vec![block_outbound(&tag)], Vec::new());
            }
            let mut pairs: Vec<(&str, J)> = vec![
                ("type", s(&outbound.kind)),
                ("tag", s(&tag)),
                ("server", s(&outbound.host)),
                ("server_port", n(outbound.port as i64)),
            ];
            if outbound.kind == "socks" {
                pairs.push(("version", s("5")));
            }
            if !outbound.username.is_empty() {
                pairs.push(("username", s(&outbound.username)));
            }
            if !outbound.password.is_empty() {
                pairs.push(("password", s(&outbound.password)));
            }
            (vec![obj(pairs)], Vec::new())
        }
        "wireguard" | "warp" => {
            let profiles = outbound.wg_profiles();
            let parsed: Vec<WgConfig> = profiles
                .iter()
                .filter_map(|p| parse_wg_config(&p.wg_config).ok())
                .collect();
            if parsed.is_empty() {
                return (vec![block_outbound(&tag)], Vec::new());
            }
            if parsed.len() == 1 {
                (Vec::new(), vec![wg_endpoint_json(&tag, &parsed[0])])
            } else {
                let mut endpoints = Vec::new();
                let mut member_tags = Vec::new();
                for (i, cfg) in parsed.iter().enumerate() {
                    let ptag = format!("{}-p{}", tag, i);
                    member_tags.push(ptag.clone());
                    endpoints.push(wg_endpoint_json(&ptag, cfg));
                }
                let group = obj(vec![
                    ("type", s("urltest")),
                    ("tag", s(&tag)),
                    (
                        "outbounds",
                        arr(member_tags.iter().map(|t| s(t)).collect()),
                    ),
                    ("url", s("https://www.gstatic.com/generate_204")),
                    ("interval", s("3m")),
                    ("tolerance", n(50)),
                    ("interrupt_exist_connections", b(false)),
                ]);
                (vec![group], endpoints)
            }
        }
        "tor" | "psiphon" | "awg" | "openvpn" | "xray" => {
            match helper_socks_port(state, outbound) {
                Some(port) => (vec![socks_outbound(&tag, port)], Vec::new()),
                None => (vec![block_outbound(&tag)], Vec::new()),
            }
        }
        _ => (vec![block_outbound(&tag)], Vec::new()),
    }
}

/// Selector/urltest outbound for one entity's attachment.
/// Empty enabled members => block under the same tag (fail-closed).
fn routing_json(owner: &str, members: &[&Outbound], selected: &str, mode: &str) -> J {
    let tag = routing_tag(owner);
    let member_tags: Vec<String> = members.iter().map(|o| outbound_tag(&o.id)).collect();
    if member_tags.is_empty() {
        return block_outbound(&tag);
    }
    match mode {
        "urltest" => obj(vec![
            ("type", s("urltest")),
            ("tag", s(&tag)),
            ("outbounds", arr(member_tags.iter().map(|t| s(t)).collect())),
            ("url", s("https://www.gstatic.com/generate_204")),
            ("interval", s("3m")),
            ("tolerance", n(50)),
            ("interrupt_exist_connections", b(false)),
        ]),
        "fallback" => obj(vec![
            // sing-box has no fallback type; fast urltest is the honest
            // equivalent (see module docs).
            ("type", s("urltest")),
            ("tag", s(&tag)),
            ("outbounds", arr(member_tags.iter().map(|t| s(t)).collect())),
            ("url", s("https://www.gstatic.com/generate_204")),
            ("interval", s("10s")),
            ("tolerance", n(0)),
            ("interrupt_exist_connections", b(false)),
        ]),
        _ => {
            // selector
            let default_tag = members
                .iter()
                .find(|o| o.id == selected)
                .map(|o| outbound_tag(&o.id))
                .unwrap_or_else(|| member_tags[0].clone());
            obj(vec![
                ("type", s("selector")),
                ("tag", s(&tag)),
                ("outbounds", arr(member_tags.iter().map(|t| s(t)).collect())),
                ("default", s(&default_tag)),
                ("interrupt_exist_connections", b(false)),
            ])
        }
    }
}

pub fn generate(state: &State) -> J {
    // MTProto runs as an mtg sidecar (services.rs), never in sing-box.
    // Fronted WS inbounds move to loopback (base + per-outbound
    // variants); the Xray front owns their public port.
    let (fronts, shadowtls_ports) = plan_loopbacks(state);
    let mut inbounds: Vec<J> = Vec::new();
    for inbound in state.inbounds.iter().filter(|i| i.enabled && !i.is_mtproto()) {
        if inbound.is_shadowtls() {
            inbounds.push(inbound_json(state, inbound));
            if let Some((_, port)) =
                shadowtls_ports.iter().find(|(id, _)| id == &inbound.id)
            {
                inbounds.push(shadowtls_ss_json(state, inbound, *port));
            }
            continue;
        }
        match fronts.iter().find(|f| f.inbound_id == inbound.id) {
            Some(front) if front.kind == "xhttp" => {
                // Public port is Xray-front-owned; sing-box only sees
                // the loopback SOCKS inbounds (base + variants).
                inbounds.push(socks_loopback_json(
                    state,
                    inbound,
                    &socks_tag(&inbound.id),
                    front.socks_base_port,
                    None,
                ));
                for v in &front.variants {
                    inbounds.push(socks_loopback_json(
                        state,
                        inbound,
                        &variant_socks_tag(&inbound.id, &v.outbound_id),
                        v.socks_port,
                        Some(&v.allowed_users),
                    ));
                }
            }
            Some(front) => {
                let base_path = if inbound.path.is_empty() {
                    "/".to_string()
                } else {
                    inbound.path.clone()
                };
                inbounds.push(ws_loopback_json(
                    state,
                    inbound,
                    &inbound_tag(&inbound.id),
                    front.base_loopback_port,
                    &base_path,
                    None,
                ));
                for v in &front.variants {
                    inbounds.push(ws_loopback_json(
                        state,
                        inbound,
                        &variant_tag(&inbound.id, &v.outbound_id),
                        v.loopback_port,
                        &v.path,
                        Some(&v.allowed_users),
                    ));
                }
            }
            None => inbounds.push(inbound_json(state, inbound)),
        }
    }

    let mut outbounds: Vec<J> = Vec::new();
    let mut endpoints: Vec<J> = Vec::new();
    for o in &state.outbounds {
        let (mut obs, mut eps) = outbound_json(state, o);
        outbounds.append(&mut obs);
        endpoints.append(&mut eps);
    }
    // One selector/urltest per attachment owner: every user and
    // inbound with attached outbounds, plus the implicit default.
    for u in &state.users {
        if !u.outbounds.is_empty() {
            outbounds.push(routing_json(
                &format!("user-{}", u.id),
                &state.attached_outbounds(&u.outbounds),
                &u.selected_outbound,
                &u.routing_mode,
            ));
        }
    }
    for i in &state.inbounds {
        if !i.outbounds.is_empty() {
            outbounds.push(routing_json(
                &format!("inbound-{}", i.id),
                &state.attached_outbounds(&i.outbounds),
                &i.selected_outbound,
                &i.routing_mode,
            ));
        }
    }
    outbounds.push(routing_json(
        "default",
        &state.attached_outbounds(&["direct".to_string()]),
        "direct",
        "selector",
    ));

    // Route rules: auth_user -> effective attachment tag.
    let mut rules: Vec<J> = vec![obj(vec![("action", s("sniff"))])];
    for inbound in state.inbounds.iter().filter(|i| i.enabled && !i.is_mtproto()) {
        let rule_tag = if inbound.is_xhttp() {
            socks_tag(&inbound.id)
        } else if inbound.is_shadowtls() {
            shadowtls_ss_tag(&inbound.id)
        } else {
            inbound_tag(&inbound.id)
        };
        // One rule per (inbound, user), never grouped: clash_api
        // /connections carries no user field, but its `rule` string
        // echoes this rule (`auth_user=<name> => route(...)`), which
        // is how usage counting attributes bytes (usage.rs). A
        // grouped rule would make every connection ambiguous.
        for user in state.users.iter().filter(|u| u.active()) {
            let routing = state.effective_routing(user, inbound);
            if routing.members.is_empty() {
                continue;
            }
            rules.push(obj(vec![
                ("inbound", arr(vec![s(&rule_tag)])),
                ("auth_user", arr(vec![s(&user.name)])),
                ("outbound", s(&routing_tag(&routing.owner))),
            ]));
        }
    }
    // WS/XHTTP variant inbounds: allowed users -> exactly that outbound.
    for front in &fronts {
        for v in &front.variants {
            let tag = if front.kind == "xhttp" {
                variant_socks_tag(&front.inbound_id, &v.outbound_id)
            } else {
                variant_tag(&front.inbound_id, &v.outbound_id)
            };
            // Per-user variant rules too (see above): the variant
            // outbound is shared, so only the rule's auth_user can
            // attribute a variant connection to its user.
            for name in &v.allowed_users {
                rules.push(obj(vec![
                    ("inbound", arr(vec![s(&tag)])),
                    ("auth_user", arr(vec![s(name)])),
                    ("outbound", s(&outbound_tag(&v.outbound_id))),
                ]));
            }
        }
    }
    // Fail-closed: unmatched traffic is blocked.
    outbounds.push(block_outbound("block"));
    let final_tag = "block".to_string();

    let mut clash: Vec<(&str, J)> = vec![(
        "external_controller",
        s(&format!("127.0.0.1:{}", CLASH_API_PORT)),
    )];
    if !state.api_token.is_empty() {
        // Reuse the panel api_token as the clash secret (documented).
        clash.push(("secret", s(&state.api_token)));
    }

    let mut root: Vec<(&str, J)> = vec![
        (
            "log",
            obj(vec![("level", s("info")), ("timestamp", b(true))]),
        ),
        ("inbounds", arr(inbounds)),
        ("outbounds", arr(outbounds)),
    ];
    if !endpoints.is_empty() {
        root.push(("endpoints", arr(endpoints)));
    }
    root.push((
        "route",
        obj(vec![("rules", arr(rules)), ("final", s(&final_tag))]),
    ));
    root.push((
        "experimental",
        obj(vec![
            ("clash_api", obj(clash)),
            (
                "cache_file",
                obj(vec![
                    ("enabled", b(true)),
                    (
                        "path",
                        s(&util::home_dir()
                            .join("etc")
                            .join("cache.db")
                            .to_string_lossy()),
                    ),
                ]),
            ),
        ]),
    ));
    obj(root)
}

/// Prepare + write config + verify with `sing-box check` when present.
/// Report: {ok, config_verified, binary_present, error, warnings, path}.
pub fn sync(state: &State) -> J {
    // Port conflicts (incl. panel API / SSH / MTProto collisions) are
    // rejected here too, before writing a config or starting anything.
    if let Err(e) = state.validate() {
        return obj(vec![
            ("ok", b(false)),
            ("config_verified", b(false)),
            ("binary_present", b(find_sing_box().is_some())),
            ("error", s(&e)),
            ("warnings", arr(vec![])),
            ("path", s(&config_path().to_string_lossy())),
        ]);
    }
    let mut prepared = state.clone();
    let mut errors = prepare(&mut prepared);
    let config = generate(&prepared);
    let warnings = config_warnings(&prepared);
    let path = config_path();

    if let Err(e) = util::ensure_dirs().and_then(|_| util::write_atomic(&path, &config.pretty())) {
        errors.push(e);
    }
    // Persist generated keys/certs so links and the next sync agree.
    if prepared.to_json().stringify() != state.to_json().stringify() {
        if let Err(e) = crate::state::save(&prepared) {
            errors.push(format!("persisting generated keys/certs failed: {}", e));
        }
    }

    let binary = find_sing_box();
    let mut verified = false;
    if let Some(bin) = &binary {
        match Command::new(bin)
            .arg("check")
            .arg("-c")
            .arg(&path)
            .output()
        {
            Ok(output) if output.status.success() => verified = true,
            Ok(output) => {
                let detail = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                errors.push(format!(
                    "sing-box check failed: {}",
                    detail.trim().chars().take(2000).collect::<String>()
                ));
            }
            Err(e) => errors.push(format!("running sing-box check failed: {}", e)),
        }
    }

    obj(vec![
        ("ok", b(errors.is_empty())),
        ("config_verified", b(verified)),
        ("binary_present", b(binary.is_some())),
        ("error", s(&errors.join("; "))),
        ("warnings", arr(warnings.iter().map(|w| s(w)).collect())),
        ("path", s(&path.to_string_lossy())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Outbound, Profile, User};

    const WG: &str = "[Interface]\nPrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 172.16.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\nPersistentKeepalive = 25\n";

    fn sample() -> State {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".to_string(),
            name: "🔥 Mahdi".to_string(),
            uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            ..User::default()
        });
        let mut inbound = Inbound {
            id: "reality".to_string(),
            name: "Reality".to_string(),
            protocol: "vless-reality".to_string(),
            port: 25338,
            sni: "www.microsoft.com".to_string(),
            ..Inbound::default()
        };
        inbound.extra.set("reality_private", s("priv"));
        inbound.extra.set("reality_public", s("pub"));
        inbound.extra.set("short_id", s("abcd1234"));
        st.inbounds.push(inbound);
        st.outbounds.push(Outbound {
            id: "proton".to_string(),
            name: "Proton".to_string(),
            kind: "wireguard".to_string(),
            profiles: vec![
                Profile { name: "NL".to_string(), wg_config: WG.to_string() },
                Profile { name: "DE".to_string(), wg_config: WG.to_string() },
            ],
            ..Outbound::default()
        });
        st.outbounds.push(Outbound {
            id: "psiphon".to_string(),
            name: "Psiphon".to_string(),
            kind: "psiphon".to_string(),
            ..Outbound::default()
        });
        // User attachment wins; inbound attachment is urltest.
        st.users[0].outbounds = vec!["direct".to_string(), "proton".to_string()];
        st.users[0].selected_outbound = "proton".to_string();
        st.inbounds[0].outbounds = vec!["proton".to_string(), "psiphon".to_string()];
        st.inbounds[0].routing_mode = "urltest".to_string();
        st
    }

    #[test]
    fn generate_multi_outbound_attachment_interrupt_false() {
        let st = sample();
        let cfg = generate(&st);
        let text = cfg.stringify();

        // Multi-profile WG: two endpoints + urltest group out-proton.
        let endpoints = cfg.get_arr("endpoints");
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].get_str("tag"), "out-proton-p0");
        assert_eq!(endpoints[0].get_str("type"), "wireguard");

        let outbounds = cfg.get_arr("outbounds");
        let wg_group = outbounds
            .iter()
            .find(|o| o.get_str("tag") == "out-proton")
            .expect("wg urltest group");
        assert_eq!(wg_group.get_str("type"), "urltest");
        assert_eq!(wg_group.get_arr("outbounds").len(), 2);
        assert!(!wg_group.get_bool("interrupt_exist_connections"));

        let fast = outbounds
            .iter()
            .find(|o| o.get_str("tag") == "route-inbound-reality")
            .expect("inbound urltest attachment");
        assert_eq!(fast.get_str("type"), "urltest");
        assert!(!fast.get_bool("interrupt_exist_connections"));
        let user_sel = outbounds
            .iter()
            .find(|o| o.get_str("tag") == "route-user-u1")
            .expect("user selector attachment");
        assert_eq!(user_sel.get_str("type"), "selector");
        assert_eq!(user_sel.get_str("default"), "out-proton");
        assert!(!text.contains("grp-"), "{}", text);

        let psiphon = outbounds
            .iter()
            .find(|o| o.get_str("tag") == "out-psiphon")
            .expect("psiphon socks");
        assert_eq!(psiphon.get_i64("server_port"), 18081);

        // Reality inbound carries users + keys; final is block.
        assert!(text.contains("\"private_key\":\"priv\""));
        assert!(text.contains("\"auth_user\""));
        assert!(text.contains("\"final\":\"block\""));
        assert!(text.contains("127.0.0.1:19090"));
    }

    #[test]
    fn user_own_uuid_routes_to_attachment() {
        let st = sample(); // user attached: direct + proton, selected proton
        let cfg = generate(&st);
        let users = cfg.get_arr("inbounds")[0].get_arr("users");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].get_str("uuid"), st.users[0].uuid);
        let name = users[0].get_str("name").to_string();
        assert!(!name.contains('#'));
        let rules = cfg.get("route").unwrap().get_arr("rules");
        let rule = rules.iter().find(|r| r.get_arr("auth_user").iter().any(|a| a.as_str() == name)).unwrap();
        assert_eq!(rule.get_str("outbound"), "route-user-u1");
        assert_eq!(cfg.get("route").unwrap().get_str("final"), "block");
        // No enabled attached outbound: no auth entry (fail-closed).
        let mut st2 = sample();
        for o in st2.outbounds.iter_mut() { o.enabled = false; }
        let cfg2 = generate(&st2);
        assert!(cfg2.get_arr("inbounds")[0].get_arr("users").is_empty());
    }

    #[test]
    fn empty_attachment_blocks_and_helper_ports() {
        let mut st = sample();
        // User attached only to a disabled outbound: fail-closed block.
        st.outbounds.push(Outbound {
            id: "off".to_string(),
            name: "Off".to_string(),
            kind: "socks".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1080,
            enabled: false,
            ..Outbound::default()
        });
        st.users[0].outbounds = vec!["off".to_string()];
        st.users[0].selected_outbound = "off".to_string();
        st.outbounds.push(Outbound {
            id: "awg1".to_string(),
            name: "AWG".to_string(),
            kind: "awg".to_string(),
            ..Outbound::default()
        });
        let cfg = generate(&st);
        let empty = cfg
            .get_arr("outbounds")
            .iter()
            .find(|o| o.get_str("tag") == "route-user-u1")
            .unwrap()
            .clone();
        assert_eq!(empty.get_str("type"), "block");
        let awg = st.find_outbound("awg1").unwrap().clone();
        // awg1 is outbounds[4] (direct, proton, psiphon, off, awg1).
        assert_eq!(helper_socks_port(&st, &awg), Some(19104));
        assert!(config_warnings(&st).iter().any(|w| w.contains("no enabled attached")));
    }

    #[test]
    fn reality_sni_heals_and_mtproto_excluded() {
        let mut st = sample();
        st.settings.host = "nl.example.com".to_string();
        st.inbounds[0].sni = "127.0.0.1".to_string();
        st.inbounds[0].host = "nl.example.com".to_string();
        st.inbounds.push(Inbound {
            id: "tg".to_string(),
            name: "TG".to_string(),
            protocol: "mtproto".to_string(),
            port: 8445,
            sni: "www.microsoft.com".to_string(),
            ..Inbound::default()
        });
        let cfg = generate(&st);
        let text = cfg.stringify();
        assert!(text.contains("\"server_name\":\"www.microsoft.com\"") || text.contains("www.microsoft.com"), "{}", text);
        assert!(!text.contains("127.0.0.1\",\"server_port\":443"), "{}", text);
        assert!(!text.contains("in-tg"), "{}", text);
        assert_eq!(cfg.get_arr("inbounds").len(), 1);
        // prepare heals stored state too
        let mut st2 = st.clone();
        st2.inbounds[0].sni = String::new();
        let _ = prepare(&mut st2);
        assert_eq!(st2.inbounds[0].sni, "www.microsoft.com");
        assert!(st2.inbounds[1].mtproto_secret().starts_with("ee"));
    }

    #[test]
    fn cert_fingerprint_from_pem() {
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            util::b64_encode(b"fake-der")
        );
        assert_eq!(
            cert_fingerprint(&pem).unwrap(),
            util::sha256_hex(b"fake-der")
        );
        assert_eq!(fingerprint_colon("abcd"), "AB:CD");
    }
    #[test]
    fn ws_variant_plan_generate_and_front() {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".into(), name: "x".into(),
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            ..User::default()
        });
        st.inbounds.push(Inbound {
            id: "ws".into(), name: "ws".into(), protocol: "vless-ws".into(),
            port: 25571, path: "/ws".into(), ..Inbound::default()
        });
        st.outbounds.push(Outbound {
            id: "socks1".into(), name: "Socks".into(), kind: "socks".into(),
            host: "127.0.0.1".into(), port: 1080, ..Outbound::default()
        });
        st.users[0].outbounds = vec!["direct".into(), "socks1".into()];
        st.users[0].selected_outbound = "direct".into();
        // No stored paths yet: no front, public TLS inbound as before.
        assert!(ws_front_plan(&st).is_empty());
        st.heal_variant_paths();
        let p_direct = st.inbounds[0].variant_path("direct").unwrap();
        let p_socks = st.inbounds[0].variant_path("socks1").unwrap();
        assert_ne!(p_direct, p_socks);
        assert_ne!(p_direct, "/ws");
        // Stable across re-heal; pruned when member removed.
        st.heal_variant_paths();
        assert_eq!(st.inbounds[0].variant_path("socks1").unwrap(), p_socks);
        let plan = ws_front_plan(&st);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].variants.len(), 2);
        let cfg = generate(&st);
        let inbounds = cfg.get_arr("inbounds");
        assert_eq!(inbounds.len(), 3);
        // Base + variants loopback plain WS, same UUID everywhere.
        for ib in inbounds {
            assert_eq!(ib.get_str("listen"), "127.0.0.1");
            assert!(ib.get("tls").is_none());
            assert_eq!(ib.get_arr("users")[0].get_str("uuid"), st.users[0].uuid);
        }
        let rules = cfg.get("route").unwrap().get_arr("rules");
        let var_rule = rules.iter().find(|r| {
            r.get_arr("inbound").iter().any(|i| i.as_str() == "in-ws-v-socks1")
        }).unwrap();
        assert_eq!(var_rule.get_str("outbound"), "out-socks1");
        // Loopback WS: no Host header gate, early data accepted.
        for ib in inbounds {
            let tr = ib.get("transport").unwrap();
            assert!(tr.get("headers").is_none(), "{}", tr.stringify());
            assert_eq!(tr.get_i64("max_early_data"), 8192);
        }
        // Xray front: public port, fallbacks base+variants (bare +
        // ?ed= early-data forms), alpn http/1.1 only.
        let front = wsfront_config(&st).unwrap();
        // inbounds[0] is the stats api; the WS front carries a tag.
        let front_ib = front
            .get_arr("inbounds")
            .iter()
            .find(|i| i.get_str("tag") == "front-ws")
            .unwrap();
        let fb = front_ib.get("settings").unwrap().get_arr("fallbacks");
        assert_eq!(fb.len(), 3 * 7);
        assert!(fb.iter().any(|f| f.get_str("path") == p_socks));
        assert!(fb.iter().any(|f| f.get_str("path") == format!("{}?ed=2048", p_socks)));
        assert!(fb.iter().any(|f| f.get_str("path") == "/ws?ed=2048"));
        let alpn = front_ib
            .get("streamSettings").unwrap()
            .get("tlsSettings").unwrap()
            .get_arr("alpn");
        assert_eq!(alpn.len(), 1);
        assert_eq!(alpn[0].as_str(), "http/1.1");
        assert_eq!(front_ib.get_i64("port"), 25571);
        assert!(front.get("stats").is_some());
        // Detach -> path pruned -> regenerated on re-attach.
        st.users[0].outbounds = vec!["direct".into()];
        st.heal_variant_paths();
        assert!(st.inbounds[0].variant_path("socks1").is_none());
    }

    #[test]
    fn xhttp_and_shadowtls_generate_and_front() {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".into(), name: "x".into(),
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            outbounds: vec!["direct".into(), "socks1".into()],
            selected_outbound: "direct".into(),
            ..User::default()
        });
        st.outbounds.push(Outbound {
            id: "socks1".into(), name: "Socks".into(), kind: "socks".into(),
            host: "127.0.0.1".into(), port: 1080, ..Outbound::default()
        });
        st.inbounds.push(Inbound {
            id: "xh".into(), name: "XH".into(), protocol: "vless-xhttp".into(),
            port: 25572, path: "/xh".into(), ..Inbound::default()
        });
        st.inbounds.push(Inbound {
            id: "st".into(), name: "ST".into(), protocol: "shadowtls".into(),
            port: 25573, sni: "www.microsoft.com".into(), ..Inbound::default()
        });
        st.inbounds.push(Inbound {
            id: "any".into(), name: "Any".into(), protocol: "anytls".into(),
            port: 25574, ..Inbound::default()
        });
        st.heal_variant_paths();
        assert!(st.inbounds[0].variant_path("socks1").is_some());
        assert!(st.inbounds[1].variant_path("socks1").is_none());

        let plan = front_plan(&st);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].kind, "xhttp");
        assert_eq!(plan[0].variants.len(), 2);
        assert!(plan[0].socks_base_port >= 19400);

        let cfg = generate(&st);
        let inbounds = cfg.get_arr("inbounds");
        let tags: Vec<&str> = inbounds.iter().map(|i| i.get_str("tag")).collect();
        // xhttp: socks base + 2 variant socks; shadowtls + ss detour; anytls.
        for want in ["in-xh-socks", "in-xh-v-direct-socks", "in-xh-v-socks1-socks",
                     "in-st", "in-st-ss", "in-any"] {
            assert!(tags.contains(&want), "{:?}", tags);
        }
        let st_ib = inbounds.iter().find(|i| i.get_str("tag") == "in-st").unwrap();
        assert_eq!(st_ib.get_str("type"), "shadowtls");
        assert_eq!(st_ib.get_i64("version"), 3);
        assert_eq!(st_ib.get_str("detour"), "in-st-ss");
        assert_eq!(
            st_ib.get("handshake").unwrap().get_str("server"),
            "www.microsoft.com"
        );
        assert_eq!(st_ib.get_arr("users")[0].get_str("password"), st.users[0].uuid);
        let socks_ib = inbounds.iter().find(|i| i.get_str("tag") == "in-xh-socks").unwrap();
        assert_eq!(socks_ib.get_arr("users")[0].get_str("username"), "x");
        assert_eq!(socks_ib.get_arr("users")[0].get_str("password"), st.users[0].uuid);
        let rules = cfg.get("route").unwrap().get_arr("rules");
        let var_rule = rules.iter().find(|r| {
            r.get_arr("inbound").iter().any(|i| i.as_str() == "in-xh-v-socks1-socks")
        }).unwrap();
        assert_eq!(var_rule.get_str("outbound"), "out-socks1");
        let st_rule = rules.iter().find(|r| {
            r.get_arr("inbound").iter().any(|i| i.as_str() == "in-st-ss")
        }).unwrap();
        assert_eq!(st_rule.get_str("outbound"), "route-user-u1");

        // Front: public xhttp port, loopback xhttp inbounds with the
        // real user, socks outbounds into sing-box, stats api.
        let front = front_config(&st).unwrap();
        let fibs = front.get_arr("inbounds");
        let front_ib = fibs.iter().find(|i| i.get_str("tag") == "front-xh").unwrap();
        assert_eq!(front_ib.get_i64("port"), 25572);
        let base = fibs.iter().find(|i| i.get_str("tag") == "xh-xh-base").unwrap();
        assert_eq!(
            base.get("streamSettings").unwrap().get_str("network"),
            "xhttp"
        );
        assert_eq!(
            base.get("settings").unwrap().get_arr("clients")[0].get_str("id"),
            st.users[0].uuid
        );
        assert_eq!(
            base.get("settings").unwrap().get_arr("clients")[0].get_str("email"),
            "x"
        );
        assert!(fibs.iter().any(|i| i.get_str("tag") == "api"
            && i.get_i64("port") == XRAY_STATS_PORT as i64));
        let fb = front_ib.get("settings").unwrap().get_arr("fallbacks");
        assert!(fb.iter().any(|f| f.get_str("path") == "/xh"));
    }
}
