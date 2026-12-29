//! CLI + JSON API dispatch (SPEC.md: api.rs + main.rs, Agent B).
//!
//! `acheron <cmd> [flags]`        human output
//! `acheron api <cmd> [flags]`    exactly one JSON object on stdout,
//!                                errors `{ok:false,error,code}`, exit 1
//! HTTP (http.rs) calls `dispatch()` with the same command words, so CLI,
//! API and HTTP can never drift apart.
//!
//! Payloads: `--json '<obj>'`, `--stdin` (JSON object on stdin),
//! `--file <path>` (JSON), plus `--key value` / `--key=value` flags which
//! override payload fields. Flag values are typed (bool/int/string);
//! known string fields stay strings even when they look numeric.
//!
//! After every state mutation: validate -> save -> singbox::sync, and the
//! sync report is included as `sync` in the result.

use crate::dns;
use crate::helpers;
use crate::http;
use crate::json::{arr, b, n, obj, s, J};
use crate::model::{DnsTunnel, Group, Inbound, Outbound, Profile, State, User};
use crate::services;
use crate::singbox;
use crate::state;
use crate::sub;
use crate::util;
use std::io::Read;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const INBOUND_PROTOCOLS: &[&str] = &[
    "vless-reality", "vless-ws", "vless-grpc", "vmess-ws", "vmess-tcp",
    "trojan", "shadowsocks", "anytls", "hysteria2", "tuic", "mtproto",
];
const OUTBOUND_KINDS: &[&str] = &[
    "direct", "socks", "http", "wireguard", "awg", "openvpn", "xray",
    "tor", "psiphon", "warp",
];
/// Outbound kinds backed by a helper process (sleep/wake apply).
const HELPER_KINDS: &[&str] = &["tor", "psiphon", "awg", "openvpn", "xray"];
const DNS_KINDS: &[&str] = &["dnstt", "slipstream", "vaydns"];

#[derive(Debug)]
pub struct ApiErr {
    pub code: String,
    pub msg: String,
}
impl ApiErr {
    fn new(code: &str, msg: impl Into<String>) -> Self {
        ApiErr { code: code.to_string(), msg: msg.into() }
    }
    fn invalid(msg: impl Into<String>) -> Self { Self::new("invalid", msg) }
    fn not_found(what: &str, key: &str) -> Self {
        Self::new("not_found", format!("{} not found: {}", what, key))
    }
    pub fn to_json(&self) -> J {
        obj(vec![("ok", b(false)), ("error", s(&self.msg)), ("code", s(&self.code))])
    }
}
impl From<String> for ApiErr {
    fn from(msg: String) -> Self { ApiErr::new("error", msg) }
}
type R = Result<J, ApiErr>;

// ---------- small J helpers ----------

fn ok(pairs: Vec<(&str, J)>) -> J {
    let mut v: Vec<(&str, J)> = vec![("ok", b(true))];
    v.extend(pairs);
    obj(v)
}
fn set(j: &mut J, key: &str, val: J) {
    if let J::Obj(pairs) = j {
        for p in pairs.iter_mut() {
            if p.0 == key { p.1 = val; return; }
        }
        pairs.push((key.to_string(), val));
    }
}
/// Merge `extra` object fields into `base` (extra wins). Non-objects ignored.
fn merge(mut base: J, extra: J) -> J {
    if let J::Obj(pairs) = extra {
        for (k, v) in pairs { set(&mut base, &k, v); }
    }
    base
}
/// Wrap a sub-result J: objects keep their fields (ok preserved if present),
/// anything else lands under `key`.
fn wrap(key: &str, v: J) -> J {
    match v {
        J::Obj(_) => {
            let mut r = v;
            if r.get("ok").is_none() { set(&mut r, "ok", b(true)); }
            r
        }
        other => ok(vec![(key, other)]),
    }
}
fn has(p: &J, k: &str) -> bool { matches!(p.get(k), Some(v) if !v.is_null()) }
fn pstr(p: &J, k: &str) -> String { p.get_str(k).to_string() }
fn pstr_any(p: &J, ks: &[&str]) -> Option<String> {
    ks.iter().find(|k| has(p, k)).map(|k| pstr(p, k))
}
fn pi64_any(p: &J, ks: &[&str]) -> Option<i64> {
    ks.iter().find(|k| has(p, k)).map(|k| p.get_i64(k))
}
fn pbool_any(p: &J, ks: &[&str]) -> Option<bool> {
    ks.iter().find(|k| has(p, k)).map(|k| p.get_bool(k))
}
fn str_list(p: &J, k: &str) -> Option<Vec<String>> {
    if !has(p, k) { return None; }
    Some(p.get_arr(k).iter().map(|v| v.as_str().to_string()).collect())
}
/// Target key for get/edit/remove/...: payload id/name/user/token or _pos[i].
fn key_of(p: &J) -> Option<String> {
    for k in ["id", "name", "user", "token", "key"] {
        let v = p.get_str(k);
        if !v.is_empty() { return Some(v.to_string()); }
    }
    let pos = p.get_arr("_pos");
    pos.first().map(|v| v.as_str().to_string()).filter(|v| !v.is_empty())
}
fn pos(p: &J, i: usize) -> Option<String> {
    p.get_arr("_pos").get(i).map(|v| v.as_str().to_string()).filter(|v| !v.is_empty())
}
fn req_key(p: &J, what: &str) -> Result<String, ApiErr> {
    key_of(p).ok_or_else(|| ApiErr::invalid(format!("{} id or name required", what)))
}
/// Unwrap `{user:{...}}`-style payloads for create/import.
fn unwrap_payload<'a>(p: &'a J, key: &str) -> &'a J {
    match p.get(key) {
        Some(v @ J::Obj(_)) => v,
        _ => p,
    }
}

// ---------- lookup / id helpers ----------

fn find_idx<T>(items: &[T], key: &str, id: impl Fn(&T) -> &str, name: impl Fn(&T) -> &str)
    -> Option<usize>
{
    items.iter().position(|it| id(it) == key || name(it) == key)
        .or_else(|| items.iter().position(|it| name(it).eq_ignore_ascii_case(key)))
}
fn user_idx(st: &State, key: &str) -> Result<usize, ApiErr> {
    find_idx(&st.users, key, |u| &u.id, |u| &u.name)
        .ok_or_else(|| ApiErr::not_found("user", key))
}
fn inbound_idx(st: &State, key: &str) -> Result<usize, ApiErr> {
    find_idx(&st.inbounds, key, |i| &i.id, |i| &i.name)
        .ok_or_else(|| ApiErr::not_found("inbound", key))
}
fn outbound_idx(st: &State, key: &str) -> Result<usize, ApiErr> {
    find_idx(&st.outbounds, key, |o| &o.id, |o| &o.name)
        .ok_or_else(|| ApiErr::not_found("outbound", key))
}
fn group_idx(st: &State, key: &str) -> Result<usize, ApiErr> {
    find_idx(&st.groups, key, |g| &g.id, |g| &g.name)
        .ok_or_else(|| ApiErr::not_found("group", key))
}
fn dns_idx(st: &State, key: &str) -> Result<usize, ApiErr> {
    find_idx(&st.dns_tunnels, key, |d| &d.id, |d| &d.name)
        .ok_or_else(|| ApiErr::not_found("dns tunnel", key))
}
fn unique_id(existing: &[String], wanted: &str, name: &str) -> String {
    let base = if !wanted.is_empty() { util::slug(wanted) } else { util::slug(name) };
    if !existing.iter().any(|e| e == &base) { return base; }
    for i in 2..10000 {
        let cand = format!("{}-{}", base, i);
        if !existing.iter().any(|e| e == &cand) { return cand; }
    }
    format!("{}-{}", base, util::rand_hex(4))
}
/// Resolve a group reference (id or name) to the stored group id; "" stays "".
fn resolve_group(groups: &[Group], v: &str) -> String {
    if v.is_empty() { return String::new(); }
    match find_idx(groups, v, |g| &g.id, |g| &g.name) {
        Some(i) => groups[i].id.clone(),
        None => v.to_string(), // validate() will reject unknown groups if it checks
    }
}
fn resolve_outbound(outbounds: &[Outbound], v: &str) -> String {
    if v.is_empty() { return String::new(); }
    match find_idx(outbounds, v, |o| &o.id, |o| &o.name) {
        Some(i) => outbounds[i].id.clone(),
        None => v.to_string(),
    }
}

// ---------- mutation finish: validate + save + sync ----------

fn finish(st: &State, mut result: J) -> R {
    st.validate().map_err(|e| ApiErr::new("validation", e))?;
    state::save(st)?;
    let report = singbox::sync(st);
    set(&mut result, "sync", report);
    // MTProto sidecars reconcile on every mutation (start/stop/restart);
    // failures (e.g. mtg download) are named in `mtproto`, not hidden.
    let healed = state::load();
    set(&mut result, "mtproto", services::sync_mtproto(&healed));
    // Enabled cloudflared: upgrade an older-than-pin managed binary
    // (and restart the tunnel on it) as part of every sync.
    set(&mut result, "cloudflared", services::sync_cloudflared(&healed));
    set(&mut result, "wsfront", services::sync_wsfront(&healed));
    Ok(result)
}
fn save_only(st: &State) -> Result<(), ApiErr> {
    st.validate().map_err(|e| ApiErr::new("validation", e))?;
    state::save(st)?;
    Ok(())
}

// ---------- full (secret-bearing) views, for --secrets / export ----------

fn user_full(u: &User) -> J {
    obj(vec![
        ("id", s(&u.id)), ("name", s(&u.name)), ("uuid", s(&u.uuid)),
        ("enabled", b(u.enabled)), ("expiry_unix", n(u.expiry_unix)),
        ("traffic_limit_bytes", n(u.traffic_limit_bytes)),
        ("used_bytes", n(u.used_bytes)), ("sub_enabled", b(u.sub_enabled)),
        ("sub_token", s(&u.sub_token)), ("outbound_group", s(&u.outbound_group)),
        ("created", n(u.created)),
    ])
}
fn inbound_full(st: &State, i: &Inbound) -> J {
    let tg_host = if !st.settings.host.is_empty() {
        st.settings.host.clone()
    } else if !st.public_host.is_empty() {
        st.public_host.clone()
    } else {
        i.host.clone()
    };
    obj(vec![
        ("id", s(&i.id)), ("name", s(&i.name)), ("protocol", s(&i.protocol)),
        ("port", n(i.port as i64)), ("enabled", b(i.enabled)),
        ("sni", s(&i.sni)), ("path", s(&i.path)),
        ("service_name", s(&i.service_name)), ("host", s(&i.host)),
        ("outbound_group", s(&i.outbound_group)),
        ("cert_fingerprint", s(&i.cert_fingerprint)),
        ("cert_pem", s(&i.cert_pem)), ("cert_key_pem", s(&i.cert_key_pem)),
        ("tg_link", s(&i.tg_link(&tg_host))),
        ("mtproto_secret", s(&i.mtproto_secret())),
        ("extra", i.extra.clone()),
    ])
}
fn inbound_view(st: &State, i: &Inbound, secrets: bool) -> J {
    if secrets { inbound_full(st, i) } else { state::inbound_public(st, i) }
}
fn outbound_full(o: &Outbound) -> J {
    obj(vec![
        ("id", s(&o.id)), ("name", s(&o.name)), ("kind", s(&o.kind)),
        ("enabled", b(o.enabled)), ("host", s(&o.host)),
        ("port", n(o.port as i64)), ("username", s(&o.username)),
        ("password", s(&o.password)), ("uuid", s(&o.uuid)),
        ("flow", s(&o.flow)), ("security", s(&o.security)),
        ("sni", s(&o.sni)), ("fingerprint", s(&o.fingerprint)),
        ("public_key", s(&o.public_key)), ("short_id", s(&o.short_id)),
        ("transport", s(&o.transport)), ("path", s(&o.path)),
        ("service_name", s(&o.service_name)), ("ws_host", s(&o.ws_host)),
        ("region", s(&o.region)),
        ("profiles", arr(o.profiles.iter().map(|p| obj(vec![
            ("name", s(&p.name)), ("wg_config", s(&p.wg_config)),
        ])).collect())),
        ("wg_config", s(&o.wg_config)), ("ovpn_config", s(&o.ovpn_config)),
        ("extra", o.extra.clone()),
    ])
}
fn group_full(g: &Group) -> J {
    obj(vec![
        ("id", s(&g.id)), ("name", s(&g.name)), ("strategy", s(&g.strategy)),
        ("members", arr(g.members.iter().map(|m| s(m)).collect())),
        ("selected", s(&g.selected)),
    ])
}
fn dns_full(d: &DnsTunnel) -> J {
    obj(vec![
        ("id", s(&d.id)), ("name", s(&d.name)), ("kind", s(&d.kind)),
        ("domain", s(&d.domain)), ("listen_port", n(d.listen_port as i64)),
        ("upstream_port", n(d.upstream_port as i64)), ("enabled", b(d.enabled)),
    ])
}
fn settings_json(st: &State) -> J {
    obj(vec![
        ("host", s(&st.settings.host)), ("port", n(st.settings.port as i64)),
        ("sni", s(&st.settings.sni)), ("fingerprint", s(&st.settings.fingerprint)),
        ("flow", s(&st.settings.flow)),
        ("remark_template", s(&st.settings.remark_template)),
        ("format", s(&st.settings.format)),
        ("public_host", s(&st.public_host)),
        ("engine_port", n(st.engine_port as i64)),
        ("ssh_port", n(st.ssh_port as i64)),
    ])
}

// ---------- partial-apply (edit / create share this) ----------

fn apply_user(groups: &[Group], u: &mut User, p: &J) {
    if let Some(v) = pstr_any(p, &["name"]) { u.name = v; }
    if let Some(v) = pstr_any(p, &["uuid"]) { u.uuid = v; }
    if let Some(v) = pbool_any(p, &["enabled", "enable"]) { u.enabled = v; }
    if pbool_any(p, &["disable"]) == Some(true) { u.enabled = false; }
    if let Some(v) = pi64_any(p, &["expiry_unix", "expiry"]) { u.expiry_unix = v; }
    if let Some(days) = pi64_any(p, &["expiry_days", "days"]) {
        u.expiry_unix = if days > 0 { util::now_unix() + days * 86400 } else { 0 };
    }
    if let Some(gb) = pi64_any(p, &["traffic_limit_gb", "volume_gb"]) {
        u.traffic_limit_bytes = gb.saturating_mul(1024 * 1024 * 1024);
    }
    if let Some(v) = pi64_any(p, &["traffic_limit_bytes", "traffic_limit"]) {
        u.traffic_limit_bytes = v;
    }
    if let Some(v) = pi64_any(p, &["used_bytes"]) { u.used_bytes = v; }
    if let Some(v) = pbool_any(p, &["sub_enabled"]) { u.sub_enabled = v; }
    if let Some(v) = pstr_any(p, &["sub_token"]) { u.sub_token = v; }
    if let Some(v) = pstr_any(p, &["outbound_group", "group"]) {
        u.outbound_group = resolve_group(groups, &v);
    }
}
fn apply_inbound(groups: &[Group], i: &mut Inbound, p: &J) {
    if let Some(v) = pstr_any(p, &["name"]) { i.name = v; }
    if let Some(v) = pstr_any(p, &["protocol"]) { i.protocol = v; }
    if let Some(v) = pi64_any(p, &["port"]) { i.port = v as _; }
    if let Some(v) = pbool_any(p, &["enabled", "enable"]) { i.enabled = v; }
    if pbool_any(p, &["disable"]) == Some(true) { i.enabled = false; }
    if let Some(v) = pstr_any(p, &["sni", "domain"]) { i.sni = v; }
    if let Some(v) = pstr_any(p, &["path"]) { i.path = v; }
    if let Some(v) = pstr_any(p, &["service_name"]) { i.service_name = v; }
    if let Some(v) = pstr_any(p, &["host"]) { i.host = v; }
    if let Some(v) = pstr_any(p, &["outbound_group", "group"]) {
        i.outbound_group = resolve_group(groups, &v);
    }
    if let Some(v) = pstr_any(p, &["cert_pem"]) { i.cert_pem = v; }
    if let Some(v) = pstr_any(p, &["cert_key_pem"]) { i.cert_key_pem = v; }
    if let Some(v) = pstr_any(p, &["cert_fingerprint"]) { i.cert_fingerprint = v; }
    if let Some(v) = p.get("extra") { i.extra = merge(i.extra.clone(), v.clone()); }
    // MTProto: explicit secret set / regenerate (heal_inbounds fills a
    // fresh secret and fixes the domain suffix afterwards).
    if let Some(v) = pstr_any(p, &["mtproto_secret"]).filter(|v| !v.is_empty()) {
        i.extra.set("mtproto_secret", s(&v));
    }
    if pbool_any(p, &["regenerate_secret", "rotate_secret"]) == Some(true) {
        i.extra.set("mtproto_secret", s(""));
    }
}
fn apply_outbound(o: &mut Outbound, p: &J) {
    if let Some(v) = pstr_any(p, &["name"]) { o.name = v; }
    if let Some(v) = pstr_any(p, &["kind", "type"]) { o.kind = v; }
    if let Some(v) = pbool_any(p, &["enabled", "enable"]) { o.enabled = v; }
    if pbool_any(p, &["disable"]) == Some(true) { o.enabled = false; }
    for (keys, slot) in [
        (&["host"][..], &mut o.host), (&["username"][..], &mut o.username),
        (&["password"][..], &mut o.password), (&["uuid"][..], &mut o.uuid),
        (&["flow"][..], &mut o.flow), (&["security"][..], &mut o.security),
        (&["sni"][..], &mut o.sni), (&["fingerprint"][..], &mut o.fingerprint),
        (&["public_key"][..], &mut o.public_key),
        (&["short_id"][..], &mut o.short_id),
        (&["transport"][..], &mut o.transport), (&["path"][..], &mut o.path),
        (&["service_name"][..], &mut o.service_name),
        (&["ws_host"][..], &mut o.ws_host), (&["region"][..], &mut o.region),
        (&["wg_config"][..], &mut o.wg_config),
        (&["ovpn_config"][..], &mut o.ovpn_config),
    ] {
        if let Some(v) = pstr_any(p, keys) { *slot = v; }
    }
    if let Some(v) = pi64_any(p, &["port"]) { o.port = v as _; }
    if has(p, "profiles") {
        let profs: Vec<Profile> = p.get_arr("profiles").iter().map(|pr| Profile {
            name: pr.get_str("name").to_string(),
            wg_config: pr.get_str("wg_config").to_string(),
        }).collect();
        // Adding profiles appends when asked; plain edit replaces.
        if pbool_any(p, &["append_profiles"]) == Some(true) {
            o.profiles.extend(profs);
        } else {
            o.profiles = profs;
        }
    }
    if let Some(v) = p.get("extra") { o.extra = merge(o.extra.clone(), v.clone()); }
}
fn apply_group(outbounds: &[Outbound], g: &mut Group, p: &J) {
    if let Some(v) = pstr_any(p, &["name"]) { g.name = v; }
    if let Some(v) = pstr_any(p, &["strategy"]) { g.strategy = v; }
    if let Some(m) = str_list(p, "members") {
        g.members = m.iter().map(|v| resolve_outbound(outbounds, v)).collect();
    }
    // Append/remove semantics for attach UIs that send deltas.
    if let Some(m) = str_list(p, "add_members") {
        for v in m.iter().map(|v| resolve_outbound(outbounds, v)) {
            if !g.members.contains(&v) { g.members.push(v); }
        }
    }
    if let Some(m) = str_list(p, "remove_members") {
        let drop: Vec<String> = m.iter().map(|v| resolve_outbound(outbounds, v)).collect();
        g.members.retain(|x| !drop.contains(x));
        if drop.contains(&g.selected) {
            g.selected = g.members.first().cloned().unwrap_or_default();
        }
    }
    if let Some(v) = pstr_any(p, &["selected"]) { g.selected = resolve_outbound(outbounds, &v); }
}

/// Direct outbound attach on a user payload (`outbounds` /
/// `outbound_ids` / `attached_outbounds` / `members`): persist as the
/// members of a dedicated per-user group `user-<id>` and point the
/// user at it. Never mutates a shared group (that would change every
/// other user's sub). Unknown outbounds are a named error.
fn attach_user_outbounds(st: &mut State, user_id: &str, p: &J) -> Result<(), ApiErr> {
    let list = ["outbounds", "outbound_ids", "attached_outbounds", "members"]
        .iter()
        .find_map(|k| str_list(p, k));
    let Some(list) = list else { return Ok(()) };
    let mut members: Vec<String> = Vec::new();
    for v in &list {
        match find_idx(&st.outbounds, v, |o| &o.id, |o| &o.name) {
            Some(i) => {
                let id = st.outbounds[i].id.clone();
                if !members.contains(&id) { members.push(id); }
            }
            None => return Err(ApiErr::not_found("outbound", v)),
        }
    }
    let gid = format!("user-{}", user_id);
    match find_idx(&st.groups, &gid, |g| &g.id, |g| &g.name) {
        Some(gi) => {
            st.groups[gi].members = members.clone();
            if !members.contains(&st.groups[gi].selected) {
                st.groups[gi].selected = members.first().cloned().unwrap_or_default();
            }
        }
        None => st.groups.push(Group {
            id: gid.clone(),
            name: gid.clone(),
            strategy: "selector".to_string(),
            selected: members.first().cloned().unwrap_or_default(),
            members,
        }),
    }
    if let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) {
        u.outbound_group = gid;
    }
    Ok(())
}
fn apply_dns(d: &mut DnsTunnel, p: &J) {
    if let Some(v) = pstr_any(p, &["name"]) { d.name = v; }
    if let Some(v) = pstr_any(p, &["kind", "type"]) { d.kind = v; }
    if let Some(v) = pstr_any(p, &["domain"]) { d.domain = v; }
    if let Some(v) = pi64_any(p, &["listen_port", "port"]) { d.listen_port = v as _; }
    if let Some(v) = pi64_any(p, &["upstream_port", "upstream"]) {
        d.upstream_port = v as _;
    }
    if let Some(v) = pbool_any(p, &["enabled", "enable"]) { d.enabled = v; }
    if pbool_any(p, &["disable"]) == Some(true) { d.enabled = false; }
}
fn check_in(v: &str, allowed: &[&str], what: &str) -> Result<(), ApiErr> {
    if allowed.contains(&v) { Ok(()) } else {
        Err(ApiErr::invalid(format!("invalid {} '{}' (allowed: {})",
            what, v, allowed.join("|"))))
    }
}

// ---------- dispatch ----------

/// Command words e.g. ["users","list"], payload = flags/JSON merged object.
/// Used by CLI and HTTP alike. `serve` is CLI-only (http rejects it first).
pub fn dispatch(words: &[String], p: &J) -> R {
    let cmd: Vec<&str> = words.iter().map(|w| w.as_str()).collect();
    let secrets = p.get_bool("secrets");
    match cmd.as_slice() {
        [] | ["help"] | ["--help"] | ["-h"] => Ok(ok(vec![("help", s(HELP))])),
        ["version"] | ["--version"] | ["-V"] => Ok(ok(vec![
            ("name", s("acheron")), ("version", s(VERSION)),
        ])),
        ["health"] => Ok(ok(vec![
            ("name", s("acheron")), ("version", s(VERSION)),
            ("time", n(util::now_unix())),
        ])),
        ["status"] => cmd_status(),
        ["sync"] => {
            let st = state::load();
            // Port conflicts etc. reject the whole sync by name before
            // any sidecar (MTProto/cloudflared) is started.
            if let Err(e) = st.validate() {
                return Ok(obj(vec![
                    ("ok", b(false)),
                    ("error", s(&e)),
                    ("code", s("validation")),
                    ("sync", singbox::sync(&st)),
                ]));
            }
            let mut r = ok(vec![
                ("sync", singbox::sync(&st)),
                ("mtproto", services::sync_mtproto(&state::load())),
                ("cloudflared", services::sync_cloudflared(&state::load())),
                ("wsfront", services::sync_wsfront(&state::load())),
            ]);
            if p.get_bool("show_config") || p.get_bool("show-config") {
                set(&mut r, "config", singbox::generate(&st));
            }
            Ok(r)
        }
        ["serve"] => {
            let port = pi64_any(p, &["port"]).unwrap_or(0);
            http::serve(port).map_err(ApiErr::from)
        }

        ["users", sub] => cmd_users(sub, p, secrets),
        ["inbounds", sub] => cmd_inbounds(sub, p, secrets),
        ["outbounds", sub] => cmd_outbounds(sub, p, secrets),
        ["groups", sub] => cmd_groups(sub, p, secrets),
        ["dns", sub] => cmd_dns(sub, p),
        ["sub", sub] => cmd_sub(sub, p),
        ["sub-settings", sub] | ["sub_settings", sub] | ["settings", sub] => {
            cmd_sub_settings(sub, p)
        }
        ["cloudflared", sub] => cmd_cloudflared(sub, p),
        ["logs"] | ["logs", _] => {
            let svc = pstr_any(p, &["service"]).or_else(|| pos(p, 0))
                .or_else(|| cmd.get(1).map(|v| v.to_string()))
                .unwrap_or_else(|| "singbox".to_string())
                .replace(':', "-");
            let lines = pi64_any(p, &["lines", "n"]).unwrap_or(100).max(1) as usize;
            Ok(wrap("logs", services::logs_tail(&svc, lines)))
        }
        ["services"] => cmd_services(None, p),
        ["services", sub] => cmd_services(Some(sub), p),
        ["update"] => {
            if p.get_bool("check") {
                Ok(wrap("update", services::update_check()))
            } else {
                let st = state::load();
                Ok(wrap(
                    "update",
                    services::self_update_state_force(&st, p.get_bool("force")),
                ))
            }
        }
        ["backup"] => {
            let st = state::load();
            Ok(ok(vec![("backup", state::backup_json(&st, secrets))]))
        }
        ["restore"] => {
            let src = unwrap_payload(p, "backup").clone();
            // Strip CLI bookkeeping keys so a raw backup restores cleanly.
            let mut src = src;
            if let J::Obj(pairs) = &mut src {
                pairs.retain(|(k, _)| !matches!(k.as_str(),
                    "_pos" | "secrets" | "stdin" | "file"));
            }
            let st = state::restore(&src).map_err(ApiErr::from)?;
            finish(&st, ok(vec![("restored", b(true))]))
        }
        _ => Err(ApiErr::new("unknown_command",
            format!("unknown command: {} (try: acheron help)", words.join(" ")))),
    }
}

fn cmd_status() -> R {
    let st = state::load();
    let dns_status: Vec<J> = st.dns_tunnels.iter().map(|d| {
        merge(dns_full(d), wrap("status", dns::status(d)))
    }).collect();
    Ok(ok(vec![
        ("name", s("acheron")), ("version", s(VERSION)),
        ("time", n(util::now_unix())),
        ("home", s(&util::home_dir().to_string_lossy())),
        ("counts", obj(vec![
            ("users", n(st.users.len() as i64)),
            ("inbounds", n(st.inbounds.len() as i64)),
            ("outbounds", n(st.outbounds.len() as i64)),
            ("groups", n(st.groups.len() as i64)),
            ("dns_tunnels", n(st.dns_tunnels.len() as i64)),
        ])),
        ("public_host", s(&st.public_host)),
        ("engine_port", n(st.engine_port as i64)),
        ("ssh_port", n(st.ssh_port as i64)),
        ("services", services::status(&st)),
        ("helpers", helpers::helper_status()),
        ("cloudflared", services::cloudflared_status(&st)),
        ("mtproto", arr(st.inbounds.iter().filter(|i| i.is_mtproto())
            .map(|i| services::mtproto_status(&st, i)).collect())),
        ("dns", arr(dns_status)),
    ]))
}

fn cmd_users(sub: &str, p: &J, secrets: bool) -> R {
    let mut st = state::load();
    let view = |st: &State, u: &User| if secrets { user_full(u) } else { state::user_public(st, u) };
    match sub {
        "list" => Ok(ok(vec![("users",
            arr(st.users.iter().map(|u| view(&st, u)).collect()))])),
        "get" => {
            let i = user_idx(&st, &req_key(p, "user")?)?;
            Ok(ok(vec![("user", view(&st, &st.users[i]))]))
        }
        "add" | "create" => {
            let src = unwrap_payload(p, "user");
            let name = pstr_any(src, &["name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ApiErr::invalid("user name required"))?;
            let ids: Vec<String> = st.users.iter().map(|u| u.id.clone()).collect();
            let mut u = User {
                id: unique_id(&ids, &pstr(src, "id"), &name),
                name, uuid: util::uuid4(), enabled: true, expiry_unix: 0,
                traffic_limit_bytes: 0, used_bytes: 0, sub_enabled: true,
                sub_token: util::rand_hex(16), outbound_group: String::new(),
                created: util::now_unix(),
            };
            apply_user(&st.groups, &mut u, src);
            let uid = u.id.clone();
            st.users.push(u);
            attach_user_outbounds(&mut st, &uid, src)?;
            let out = view(&st, st.users.last().unwrap());
            finish(&st, ok(vec![("user", out)]))
        }
        "edit" => {
            let i = user_idx(&st, &req_key(p, "user")?)?;
            let src = unwrap_payload(p, "user").clone();
            apply_user(&st.groups, &mut st.users[i], &src);
            if p.get_bool("rotate_token") {
                st.users[i].sub_token = util::rand_hex(16);
            }
            if p.get_bool("rotate_uuid") { st.users[i].uuid = util::uuid4(); }
            let uid = st.users[i].id.clone();
            attach_user_outbounds(&mut st, &uid, &src)?;
            let out = view(&st, &st.users[i]);
            finish(&st, ok(vec![("user", out)]))
        }
        "remove" | "delete" => {
            let i = user_idx(&st, &req_key(p, "user")?)?;
            let removed = st.users.remove(i);
            finish(&st, ok(vec![("removed", s(&removed.id))]))
        }
        _ => Err(unknown_sub("users", sub)),
    }
}

fn cmd_inbounds(sub: &str, p: &J, secrets: bool) -> R {
    let mut st = state::load();
    match sub {
        "list" => Ok(ok(vec![("inbounds",
            arr(st.inbounds.iter().map(|i| inbound_view(&st, i, secrets)).collect()))])),
        "get" => {
            let i = inbound_idx(&st, &req_key(p, "inbound")?)?;
            Ok(ok(vec![("inbound", inbound_view(&st, &st.inbounds[i].clone(), secrets))]))
        }
        "create" | "add" => {
            let src = unwrap_payload(p, "inbound");
            let protocol = pstr_any(src, &["protocol"])
                .unwrap_or_else(|| "vless-reality".to_string());
            check_in(&protocol, INBOUND_PROTOCOLS, "protocol")?;
            let port = pi64_any(src, &["port"])
                .ok_or_else(|| ApiErr::invalid("inbound port required"))?;
            let name = pstr_any(src, &["name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| format!("{}-{}", protocol, port));
            let ids: Vec<String> = st.inbounds.iter().map(|i| i.id.clone()).collect();
            let mut ib = Inbound {
                id: unique_id(&ids, &pstr(src, "id"), &name),
                name, protocol: protocol.clone(), port: port as _, enabled: true,
                // Reality/MTProto default to www.microsoft.com via heal,
                // never inherit settings.sni (often the own hostname).
                sni: if matches!(protocol.as_str(), "vless-reality" | "mtproto") {
                    String::new()
                } else {
                    st.settings.sni.clone()
                },
                path: String::new(),
                service_name: String::new(), host: st.settings.host.clone(),
                outbound_group: String::new(), cert_fingerprint: String::new(),
                cert_pem: String::new(), cert_key_pem: String::new(),
                extra: obj(vec![]),
            };
            apply_inbound(&st.groups, &mut ib, src);
            check_in(&ib.protocol, INBOUND_PROTOCOLS, "protocol")?;
            st.inbounds.push(ib);
            // Reality SNI default/heal + MTProto domain/secret generation.
            st.heal_inbounds();
            let id = st.inbounds.last().unwrap().id.clone();
            let out = inbound_view(&st, &st.inbounds.last().unwrap().clone(), secrets);
            let mut r = finish(&st, ok(vec![("inbound", out)]))?;
            // Refresh view post-sync (cert fingerprint / keys generated).
            let healed = state::load();
            if let Some(i) = healed.find_inbound(&id) {
                set(&mut r, "inbound", inbound_view(&healed, &i.clone(), secrets));
            }
            Ok(r)
        }
        "edit" | "enable" | "disable" => {
            let i = inbound_idx(&st, &req_key(p, "inbound")?)?;
            let src = unwrap_payload(p, "inbound").clone();
            apply_inbound(&st.groups, &mut st.inbounds[i], &src);
            if sub == "enable" { st.inbounds[i].enabled = true; }
            if sub == "disable" { st.inbounds[i].enabled = false; }
            check_in(&st.inbounds[i].protocol, INBOUND_PROTOCOLS, "protocol")?;
            st.heal_inbounds();
            let id = st.inbounds[i].id.clone();
            let out = inbound_view(&st, &st.inbounds[i].clone(), secrets);
            let mut r = finish(&st, ok(vec![("inbound", out)]))?;
            let healed = state::load();
            if let Some(i) = healed.find_inbound(&id) {
                set(&mut r, "inbound", inbound_view(&healed, &i.clone(), secrets));
            }
            Ok(r)
        }
        "remove" | "delete" => {
            let i = inbound_idx(&st, &req_key(p, "inbound")?)?;
            if st.inbounds[i].is_mtproto() {
                let _ = services::stop_mtproto(&st.inbounds[i].clone());
            }
            let removed = st.inbounds.remove(i);
            finish(&st, ok(vec![("removed", s(&removed.id))]))
        }
        _ => Err(unknown_sub("inbounds", sub)),
    }
}

fn cmd_outbounds(sub: &str, p: &J, secrets: bool) -> R {
    let mut st = state::load();
    let view = |o: &Outbound| if secrets { outbound_full(o) } else { state::outbound_public(o) };
    match sub {
        "list" => Ok(ok(vec![("outbounds",
            arr(st.outbounds.iter().map(view).collect()))])),
        "get" => {
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            Ok(ok(vec![("outbound", view(&st.outbounds[i]))]))
        }
        "create" | "add" | "import" => {
            let src = unwrap_payload(p, "outbound");
            let kind = pstr_any(src, &["kind", "type"])
                .unwrap_or_else(|| "direct".to_string());
            check_in(&kind, OUTBOUND_KINDS, "outbound kind")?;
            let name = pstr_any(src, &["name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty()).unwrap_or_else(|| kind.clone());
            let ids: Vec<String> = st.outbounds.iter().map(|o| o.id.clone()).collect();
            let mut o = Outbound {
                id: unique_id(&ids, &pstr(src, "id"), &name),
                name, kind, enabled: true, host: String::new(), port: 0,
                username: String::new(), password: String::new(),
                uuid: String::new(), flow: String::new(), security: String::new(),
                sni: String::new(), fingerprint: String::new(),
                public_key: String::new(), short_id: String::new(),
                transport: String::new(), path: String::new(),
                service_name: String::new(), ws_host: String::new(),
                region: String::new(), profiles: Vec::new(),
                wg_config: String::new(), ovpn_config: String::new(),
                extra: obj(vec![]),
            };
            apply_outbound(&mut o, src);
            check_in(&o.kind, OUTBOUND_KINDS, "outbound kind")?;
            // Export carries secrets; a plain create echoes the public view
            // unless --secrets was passed.
            let out = view(&o);
            st.outbounds.push(o);
            finish(&st, ok(vec![("outbound", out)]))
        }
        "edit" => {
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            let src = unwrap_payload(p, "outbound").clone();
            apply_outbound(&mut st.outbounds[i], &src);
            check_in(&st.outbounds[i].kind, OUTBOUND_KINDS, "outbound kind")?;
            let out = view(&st.outbounds[i]);
            finish(&st, ok(vec![("outbound", out)]))
        }
        "remove" | "delete" => {
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            let removed = st.outbounds.remove(i);
            // Drop dangling group references so validate() can pass.
            for g in st.groups.iter_mut() {
                g.members.retain(|m| m != &removed.id);
                if g.selected == removed.id { g.selected = String::new(); }
            }
            finish(&st, ok(vec![("removed", s(&removed.id))]))
        }
        "test" => {
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            let o = st.outbounds[i].clone();
            let mut r = wrap("test", helpers::test_outbound(&st, &o));
            set(&mut r, "outbound", s(&o.id));
            Ok(r)
        }
        "activate" => {
            // Definition: make this outbound the selected member of the
            // default group (id/name "default", else first group, else a
            // new urltest "default" group). It becomes a member if needed.
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            let oid = st.outbounds[i].id.clone();
            st.outbounds[i].enabled = true;
            let gi = find_idx(&st.groups, "default", |g| &g.id, |g| &g.name)
                .or(if st.groups.is_empty() { None } else { Some(0) });
            let gi = match gi {
                Some(gi) => gi,
                None => {
                    st.groups.push(Group {
                        id: "default".to_string(), name: "default".to_string(),
                        strategy: "urltest".to_string(),
                        members: Vec::new(), selected: String::new(),
                    });
                    st.groups.len() - 1
                }
            };
            if !st.groups[gi].members.contains(&oid) {
                st.groups[gi].members.push(oid.clone());
            }
            st.groups[gi].selected = oid.clone();
            let gout = state::group_public(&st.groups[gi]);
            finish(&st, ok(vec![
                ("activated", s(&oid)), ("group", gout),
            ]))
        }
        "sleep" | "wake" => {
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            let o = st.outbounds[i].clone();
            if !HELPER_KINDS.contains(&o.kind.as_str()) {
                return Ok(ok(vec![
                    ("outbound", s(&o.id)), ("action", s(sub)),
                    ("note", s("no helper process for this kind; no-op")),
                ]));
            }
            let r = if sub == "sleep" {
                helpers::stop_helper(&st, &o)
            } else {
                helpers::start_helper(&st, &o)
            };
            let mut r = wrap("helper", r);
            set(&mut r, "outbound", s(&o.id));
            set(&mut r, "action", s(sub));
            Ok(r)
        }
        "export" => {
            // Explicit export = full secret-bearing object (local CLI /
            // token-authed HTTP only). Re-import with `outbounds import`.
            let i = outbound_idx(&st, &req_key(p, "outbound")?)?;
            Ok(ok(vec![("outbound", outbound_full(&st.outbounds[i]))]))
        }
        _ => Err(unknown_sub("outbounds", sub)),
    }
}

fn cmd_groups(sub: &str, p: &J, secrets: bool) -> R {
    let mut st = state::load();
    let view = |g: &Group| if secrets { group_full(g) } else { state::group_public(g) };
    match sub {
        "list" => Ok(ok(vec![("groups",
            arr(st.groups.iter().map(view).collect()))])),
        "get" => {
            let i = group_idx(&st, &req_key(p, "group")?)?;
            Ok(ok(vec![("group", view(&st.groups[i]))]))
        }
        "create" | "add" => {
            let src = unwrap_payload(p, "group");
            let name = pstr_any(src, &["name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ApiErr::invalid("group name required"))?;
            let ids: Vec<String> = st.groups.iter().map(|g| g.id.clone()).collect();
            let mut g = Group {
                id: unique_id(&ids, &pstr(src, "id"), &name),
                name, strategy: "urltest".to_string(),
                members: Vec::new(), selected: String::new(),
            };
            apply_group(&st.outbounds, &mut g, src);
            let out = view(&g);
            st.groups.push(g);
            finish(&st, ok(vec![("group", out)]))
        }
        "edit" => {
            let i = group_idx(&st, &req_key(p, "group")?)?;
            let src = unwrap_payload(p, "group").clone();
            apply_group(&st.outbounds, &mut st.groups[i], &src);
            let out = view(&st.groups[i]);
            finish(&st, ok(vec![("group", out)]))
        }
        "remove" | "delete" => {
            let i = group_idx(&st, &req_key(p, "group")?)?;
            let removed = st.groups.remove(i);
            finish(&st, ok(vec![("removed", s(&removed.id))]))
        }
        _ => Err(unknown_sub("groups", sub)),
    }
}

fn cmd_sub(sub: &str, p: &J) -> R {
    let st = state::load();
    match sub {
        "fetch" | "get" | "links" => {
            // Identify by --user/--id/--name, else --token (sub_token/uuid).
            let user = match pstr_any(p, &["user", "id", "name"])
                .filter(|v| !v.is_empty())
            {
                Some(k) => st.users[user_idx(&st, &k)?].clone(),
                None => {
                    let tok = pstr_any(p, &["token"]).or_else(|| pos(p, 0))
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| ApiErr::invalid("user or token required"))?;
                    st.users.iter()
                        .find(|u| u.sub_token == tok || u.uuid == tok)
                        .cloned()
                        .ok_or_else(|| ApiErr::not_found("user", &tok))?
                }
            };
            let format = pstr_any(p, &["format"])
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| {
                    if st.settings.format.is_empty() { "base64".to_string() }
                    else { st.settings.format.clone() }
                });
            check_in(&format, &["base64", "plain", "singbox", "clash"], "format")?;
            let cf = services::cloudflared_hostname(&st);
            let content = sub::render(&st, &user, &format, cf.as_deref());
            let links: Vec<J> = sub::user_links_cf(&st, &user, cf.as_deref())
                .iter().map(|l| obj(vec![
                    ("remark", s(&l.remark)), ("url", s(&l.url)),
                ])).collect();
            Ok(ok(vec![
                ("user", s(&user.id)), ("format", s(&format)),
                ("content", s(&content)), ("links", arr(links)),
            ]))
        }
        "check" => {
            let tok = pstr_any(p, &["token", "uuid"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ApiErr::invalid("token required"))?;
            Ok(wrap("check", sub::check(&st, &tok)))
        }
        _ => Err(unknown_sub("sub", sub)),
    }
}

fn cmd_sub_settings(sub: &str, p: &J) -> R {
    let mut st = state::load();
    match sub {
        "get" | "list" => Ok(ok(vec![("settings", settings_json(&st))])),
        "set" | "edit" => {
            let src = unwrap_payload(p, "settings");
            if let Some(v) = pstr_any(src, &["host"]) { st.settings.host = v; }
            if let Some(v) = pi64_any(src, &["port"]) { st.settings.port = v as _; }
            if let Some(v) = pstr_any(src, &["sni"]) { st.settings.sni = v; }
            if let Some(v) = pstr_any(src, &["fingerprint"]) {
                st.settings.fingerprint = v;
            }
            if let Some(v) = pstr_any(src, &["flow"]) { st.settings.flow = v; }
            if let Some(v) = pstr_any(src, &["remark_template"]) {
                st.settings.remark_template = v;
            }
            if let Some(v) = pstr_any(src, &["format"]) {
                check_in(&v, &["base64", "plain", "singbox", "clash"], "format")?;
                st.settings.format = v;
            }
            if let Some(v) = pstr_any(src, &["public_host"]) { st.public_host = v; }
            if let Some(v) = pi64_any(src, &["engine_port"]) {
                st.engine_port = v as _;
            }
            if let Some(v) = pi64_any(src, &["ssh_port"]) {
                st.ssh_port = v as _;
            }
            st.heal_inbounds();
            let out = settings_json(&st);
            finish(&st, ok(vec![("settings", out)]))
        }
        _ => Err(unknown_sub("sub-settings", sub)),
    }
}

fn cmd_dns(sub: &str, p: &J) -> R {
    let mut st = state::load();
    match sub {
        "list" => Ok(ok(vec![("dns_tunnels",
            arr(st.dns_tunnels.iter().map(dns_full).collect()))])),
        "get" => {
            let i = dns_idx(&st, &req_key(p, "dns tunnel")?)?;
            Ok(ok(vec![("dns_tunnel", dns_full(&st.dns_tunnels[i]))]))
        }
        "create" | "add" => {
            let src = unwrap_payload(p, "dns_tunnel");
            let kind = pstr_any(src, &["kind", "type"])
                .unwrap_or_else(|| "dnstt".to_string());
            check_in(&kind, DNS_KINDS, "dns kind")?;
            let domain = pstr_any(src, &["domain"]).filter(|v| !v.is_empty())
                .ok_or_else(|| ApiErr::invalid("dns domain required"))?;
            let name = pstr_any(src, &["name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty()).unwrap_or_else(|| domain.clone());
            let ids: Vec<String> = st.dns_tunnels.iter().map(|d| d.id.clone()).collect();
            let mut d = DnsTunnel {
                id: unique_id(&ids, &pstr(src, "id"), &name),
                name, kind, domain, listen_port: 5353, upstream_port: 0,
                enabled: true,
            };
            apply_dns(&mut d, src);
            check_in(&d.kind, DNS_KINDS, "dns kind")?;
            dns::validate(&d).map_err(ApiErr::from)?;
            let out = dns_full(&d);
            st.dns_tunnels.push(d);
            finish(&st, ok(vec![("dns_tunnel", out)]))
        }
        "edit" => {
            let i = dns_idx(&st, &req_key(p, "dns tunnel")?)?;
            let src = unwrap_payload(p, "dns_tunnel").clone();
            apply_dns(&mut st.dns_tunnels[i], &src);
            check_in(&st.dns_tunnels[i].kind, DNS_KINDS, "dns kind")?;
            dns::validate(&st.dns_tunnels[i]).map_err(ApiErr::from)?;
            let out = dns_full(&st.dns_tunnels[i]);
            finish(&st, ok(vec![("dns_tunnel", out)]))
        }
        "remove" | "delete" => {
            let i = dns_idx(&st, &req_key(p, "dns tunnel")?)?;
            let _ = dns::stop(&st.dns_tunnels[i]); // best effort
            let removed = st.dns_tunnels.remove(i);
            finish(&st, ok(vec![("removed", s(&removed.id))]))
        }
        "start" | "stop" => {
            let i = dns_idx(&st, &req_key(p, "dns tunnel")?)?;
            st.dns_tunnels[i].enabled = sub == "start";
            save_only(&st)?;
            let d = st.dns_tunnels[i].clone();
            let r = if sub == "start" { dns::start(&d) } else { dns::stop(&d) };
            let mut r = wrap("dns", r);
            set(&mut r, "dns_tunnel", dns_full(&d));
            Ok(r)
        }
        "status" => {
            match key_of(p) {
                Some(k) => {
                    let i = dns_idx(&st, &k)?;
                    let mut r = wrap("status", dns::status(&st.dns_tunnels[i]));
                    set(&mut r, "dns_tunnel", dns_full(&st.dns_tunnels[i]));
                    Ok(r)
                }
                None => Ok(ok(vec![("dns_tunnels", arr(st.dns_tunnels.iter()
                    .map(|d| merge(dns_full(d), wrap("status", dns::status(d))))
                    .collect()))])),
            }
        }
        _ => Err(unknown_sub("dns", sub)),
    }
}

fn cmd_cloudflared(sub: &str, p: &J) -> R {
    let mut st = state::load();
    match sub {
        "status" | "get" => Ok(wrap("cloudflared",
            services::cloudflared_status(&st))),
        "set" | "edit" => {
            let src = unwrap_payload(p, "cloudflared").clone();
            let r = services::cloudflared_set(&mut st, &src)
                .map_err(ApiErr::from)?;
            let mut out = wrap("cloudflared", r);
            // Persist whatever cloudflared_set changed + sync, per spec.
            let mut fin = finish(&st, ok(vec![]))?;
            if let Some(sync) = fin.get("sync").cloned() {
                set(&mut out, "sync", sync);
            }
            set(&mut fin, "ok", b(true));
            Ok(out)
        }
        "enable" | "disable" | "restart" => {
            if sub != "restart" {
                st.cloudflared.enabled = sub == "enable";
                save_only(&st)?;
            }
            let mut r = wrap("cloudflared",
                services::cloudflared_action(&st, sub));
            set(&mut r, "action", s(sub));
            Ok(r)
        }
        _ => Err(unknown_sub("cloudflared", sub)),
    }
}

fn cmd_services(sub: Option<&str>, p: &J) -> R {
    let st = state::load();
    match sub {
        None | Some("status") | Some("list") => {
            Ok(wrap("services", services::status(&st)))
        }
        Some(action @ ("start" | "stop" | "restart")) => {
            let svc = pstr_any(p, &["service", "name"]).or_else(|| pos(p, 0))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ApiErr::invalid(
                    "service name required (singbox|panel-api|cloudflared|helpers|all)"))?;
            Ok(wrap("services", services::action(&st, &svc, action)))
        }
        Some("nuclear-stop") => Ok(wrap("services",
            services::action(&st, "all", "nuclear-stop"))),
        Some("nuclear-start") => Ok(wrap("services",
            services::action(&st, "all", "nuclear-start"))),
        Some(other) => Err(unknown_sub("services", other)),
    }
}

fn unknown_sub(cmd: &str, sub: &str) -> ApiErr {
    ApiErr::new("unknown_command",
        format!("unknown subcommand: {} {} (try: acheron help)", cmd, sub))
}

// ---------- CLI entry ----------

const BOOL_FLAGS: &[&str] = &[
    "secrets", "stdin", "check", "help", "show_config", "show-config",
    "rotate_token", "rotate_uuid", "append_profiles", "force",
    "regenerate_secret", "rotate_secret",
];
const STRING_FLAGS: &[&str] = &[
    "name", "id", "uuid", "sub_token", "token", "host", "sni", "path",
    "service_name", "protocol", "kind", "type", "username", "password",
    "flow", "security", "fingerprint", "public_key", "short_id",
    "transport", "ws_host", "region", "wg_config", "ovpn_config",
    "domain", "format", "remark_template", "public_host", "group",
    "outbound_group", "selected", "strategy", "service", "user", "key",
    "mode", "hostname", "cert_pem", "cert_key_pem", "cert_fingerprint",
    "mtproto_secret", "domain",
    "file", "json",
];

fn flag_value(key: &str, raw: &str) -> J {
    if STRING_FLAGS.contains(&key) { return s(raw); }
    match raw {
        "true" => return b(true),
        "false" => return b(false),
        _ => {}
    }
    if let Ok(v) = raw.parse::<i64>() { return n(v); }
    s(raw)
}

/// Parse argv (after optional leading `api`) into command words + payload.
fn parse_cli(args: &[String]) -> Result<(Vec<String>, J), ApiErr> {
    let mut words: Vec<String> = Vec::new();
    let mut positionals: Vec<J> = Vec::new();
    let mut payload = obj(vec![]);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(flag) = a.strip_prefix("--") {
            let (key_raw, inline) = match flag.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (flag.to_string(), None),
            };
            let key = key_raw.replace('-', "_");
            match key.as_str() {
                "json" => {
                    let text = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            args.get(i).cloned().ok_or_else(||
                                ApiErr::invalid("--json needs a JSON object"))?
                        }
                    };
                    let parsed = J::parse(&text).map_err(ApiErr::invalid)?;
                    payload = merge(parsed, payload); // flags already seen win
                }
                "stdin" => {
                    let mut text = String::new();
                    std::io::stdin().read_to_string(&mut text)
                        .map_err(|e| ApiErr::new("io", e.to_string()))?;
                    if !text.trim().is_empty() {
                        let parsed = J::parse(text.trim())
                            .map_err(ApiErr::invalid)?;
                        payload = merge(parsed, payload);
                    }
                }
                "file" => {
                    let path = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            args.get(i).cloned().ok_or_else(||
                                ApiErr::invalid("--file needs a path"))?
                        }
                    };
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| ApiErr::new("io",
                            format!("read {}: {}", path, e)))?;
                    let parsed = J::parse(text.trim()).map_err(ApiErr::invalid)?;
                    payload = merge(parsed, payload);
                }
                _ => {
                    if let Some(v) = inline {
                        set(&mut payload, &key, flag_value(&key, &v));
                    } else if BOOL_FLAGS.contains(&key.as_str()) {
                        set(&mut payload, &key, b(true));
                    } else if let Some(next) = args.get(i + 1) {
                        if next.starts_with("--") {
                            set(&mut payload, &key, b(true));
                        } else {
                            set(&mut payload, &key, flag_value(&key, next));
                            i += 1;
                        }
                    } else {
                        set(&mut payload, &key, b(true));
                    }
                }
            }
        } else if words.len() < 2 && positionals.is_empty()
            && is_command_word(words.len(), a)
        {
            words.push(a.clone());
        } else {
            positionals.push(s(a));
        }
        i += 1;
    }
    set(&mut payload, "_pos", arr(positionals));
    Ok((words, payload))
}

/// First two non-flag words are command + subcommand (dispatch validates
/// them, unknown ones yield unknown_command); the rest are positionals.
fn is_command_word(_idx: usize, _w: &str) -> bool { true }

pub fn run(args: Vec<String>) -> i32 {
    if matches!(args.first().map(|a| a.as_str()), Some("--version") | Some("-V")) {
        println!("acheron {}", VERSION);
        return 0;
    }
    let (api_mode, rest): (bool, Vec<String>) = match args.first() {
        Some(a) if a == "api" => (true, args[1..].to_vec()),
        _ => (args.iter().any(|a| a == "--api"),
              args.into_iter().filter(|a| a != "--api").collect()),
    };
    let result = parse_cli(&rest).and_then(|(words, payload)| {
        // `acheron users` with no subcommand means list.
        let words = if words.len() == 1 && matches!(words[0].as_str(),
            "users" | "inbounds" | "outbounds" | "groups" | "dns")
        {
            vec![words[0].clone(), "list".to_string()]
        } else if words.len() == 1 && words[0] == "cloudflared" {
            vec![words[0].clone(), "status".to_string()]
        } else if words.len() == 1 && words[0] == "sub-settings" {
            vec![words[0].clone(), "get".to_string()]
        } else {
            words
        };
        dispatch(&words, &payload)
    });
    match result {
        Ok(j) => {
            if api_mode {
                println!("{}", j.stringify());
            } else {
                print_human(&rest, &j);
            }
            // A wrapped sub-result may itself report ok:false.
            if j.get_bool("ok") { 0 } else { 1 }
        }
        Err(e) => {
            if api_mode {
                println!("{}", e.to_json().stringify());
            } else {
                eprintln!("error: {} ({})", e.msg, e.code);
            }
            1
        }
    }
}

// ---------- human rendering (simple by design) ----------

fn scalar(v: &J) -> String {
    match v {
        J::Null => "-".to_string(),
        J::Bool(x) => x.to_string(),
        J::Num(x) => {
            if x.fract() == 0.0 { format!("{}", *x as i64) } else { format!("{}", x) }
        }
        J::Str(x) => x.clone(),
        J::Arr(items) => items.iter().map(scalar).collect::<Vec<_>>().join(","),
        J::Obj(_) => v.stringify(),
    }
}

fn print_human(argv: &[String], j: &J) {
    let cmd = argv.first().map(|s| s.as_str()).unwrap_or("");
    let sub = argv.get(1).map(|s| s.as_str()).unwrap_or("");
    if cmd == "help" || argv.is_empty() {
        println!("{}", HELP);
        return;
    }
    if cmd == "version" || cmd == "--version" || cmd == "-V" {
        println!("acheron {}", VERSION);
        return;
    }
    if cmd == "sub" && (sub == "fetch" || sub == "get") {
        println!("{}", j.get_str("content"));
        return;
    }
    if cmd == "backup" {
        if let Some(bk) = j.get("backup") {
            println!("{}", bk.pretty());
            return;
        }
    }
    if cmd == "logs" {
        for k in ["logs", "text", "tail"] {
            let v = j.get_str(k);
            if !v.is_empty() { println!("{}", v); return; }
        }
        if let Some(lines) = j.get("lines") {
            if let J::Arr(items) = lines {
                for it in items { println!("{}", scalar(it)); }
                return;
            }
        }
    }
    // List views: one row per item, key fields only.
    for key in ["users", "inbounds", "outbounds", "groups", "dns_tunnels"] {
        if let Some(J::Arr(items)) = j.get(key) {
            if items.is_empty() {
                println!("(no {})", key);
                return;
            }
            const FIELDS: &[&str] = &[
                "id", "name", "protocol", "kind", "strategy", "port",
                "listen_port", "upstream_port", "domain", "host", "enabled",
                "selected", "members", "sub_enabled", "expiry_unix",
            ];
            for it in items {
                let cells: Vec<String> = FIELDS.iter()
                    .filter_map(|f| it.get(f).map(|v| format!("{}={}", f, scalar(v))))
                    .collect();
                println!("{}", cells.join("  "));
            }
            return;
        }
    }
    if let Some(msg) = j.get("message") {
        println!("{}", scalar(msg));
    }
    println!("{}", j.pretty());
}

pub const HELP: &str = "\
acheron 0.2.3 — CLI/API-only server panel (sing-box core)

Usage:
  acheron <cmd> [args] [--flags]        human output
  acheron api <cmd> [args] [--flags]    one JSON object on stdout
  acheron serve [--port N]              HTTP API (Bearer token, see below)

Commands:
  status | health | version | sync [--show-config] | help
  users list|get|add|edit|remove [id-or-name] [--name N] [--expiry-unix T]
        [--traffic-limit-bytes N] [--outbound-group G] [--enabled true|false]
        [--rotate-token] [--rotate-uuid] [--secrets]
        attach outbounds: --json '{\"outbounds\":[\"direct\",\"socks1\"]}'
        (dedicated user-<id> group; WS sub: base + one random-path config per outbound, same UUID)
  inbounds list|get|create|edit|remove|enable|disable [id]
        [--name N] [--protocol P] [--port N] [--sni S] [--path /ws]
        [--service-name S] [--host H] [--outbound-group G]
        protocols: vless-reality vless-ws vless-grpc vmess-ws vmess-tcp
                   trojan shadowsocks anytls hysteria2 tuic mtproto
        mtproto: fake-TLS via mtg sidecar; sni=front domain (default
                   www.microsoft.com), secret auto-generated, tg_link in
                   list/get; [--regenerate-secret] rotates it
  outbounds list|get|create|edit|remove|test|activate|sleep|wake|export|import [id]
        [--name N] [--kind K] [--host H] [--port N] [--username U]
        [--password P] [--uuid U] [--sni S] [--region R] ...
        kinds: direct socks http wireguard awg openvpn xray tor psiphon warp
        activate = select in default group; sleep/wake = helper stop/start
        (tor/psiphon/awg/openvpn/xray; no-op note for other kinds)
        export prints the full secret-bearing object; import reads one back
  groups list|get|create|edit|remove [id] [--name N]
        [--strategy urltest|selector|fallback] [--json '{\"members\":[..]}']
        [--selected outbound-id]
  sub fetch [--user id|--token T] [--format base64|plain|singbox|clash]
  sub check <token-or-uuid>
  sub-settings get|set [--host H] [--port N] [--sni S] [--fingerprint F]
        [--flow F] [--remark-template T] [--format F] [--public-host H]
  dns list|get|create|edit|remove|start|stop|status [id]
        [--kind dnstt|slipstream|vaydns] [--domain D]
        [--listen-port N] [--upstream-port N]
  cloudflared status|set|enable|disable|restart
        set: [--mode quick|token] [--token T] [--hostname H] [--target-port N]
  logs [service] [--lines N]
  services [status] | services start|stop|restart <service>
        | services nuclear-stop | services nuclear-start
  update [--check] [--force]   (zero-setup defaults; --force reinstalls same/older)
  backup [--secrets]        restore --stdin | --json '{...}' | --file path

Payloads: --json '<obj>' / --stdin / --file path give partial objects for
create/edit/import/restore; --key value flags override payload fields.
Lists/gets mask secrets unless --secrets. Mutations validate+save+sync
and include the sync report.

State dir: $ACH_HOME or ~/.acheron
HTTP: GET /health (open), POST /api {\"cmd\":\"users list\",\"args\":{...}}
with Authorization: Bearer <api_token> (printed on serve start),
GET /sub/<token>[?format=base64|plain|singbox|clash].
No TLS in std Rust: put HTTPS in front via a cloudflared tunnel or a
reverse proxy; do not expose the plain HTTP port directly.";
