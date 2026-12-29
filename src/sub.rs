//! Subscription links and rendering (base64 / plain / singbox / clash).
//!
//! - Remark template placeholders: {user} {outbound} {inbound}; empty
//!   template (or empty result) falls back to the inbound name. Emoji in
//!   remarks are kept verbatim and percent-encoded in link fragments.
//! - TLS share links carry `pcs=<lowercase hex cert fingerprint>` (never
//!   `pinSHA256`, never allowInsecure/insecure — with no fingerprint known
//!   both are simply omitted; run sync first to generate certs). JSON
//!   formats keep their format-specific pin field (vmess JSON `pinSHA256`,
//!   sing-box `certificate`, clash `fingerprint:`).
//! - MTProto inbounds render as `tg://proxy?...` lines in plain/base64
//!   subs and are omitted from singbox/clash (no broken entry).
//! - Link host: settings.host, else state.public_host, else inbound.host,
//!   else 127.0.0.1. Link port is always the inbound's own port.
//! - `user_links` asks services::cloudflared_hostname(state) for the CF variant;
//!   `render(..., cf)` uses the passed hostname, and `None` also falls
//!   back to services::cloudflared_hostname(state). Use `user_links_cf` with an
//!   explicit Option when "no CF variant" must be forced via render_cf.
//! - One config per attached outbound: for each enabled inbound, one
//!   variant per enabled member of the user's effective outbound group
//!   (user group, else inbound group, else default), named
//!   "inbound · outbound" (a remark template with {outbound} renders
//!   that member; a template without it gets " · outbound" appended
//!   when there are several members). Each variant carries a distinct
//!   derived credential (model::variant_credential) that sing-box
//!   routes by auth_user to exactly that outbound — fail-closed, never
//!   the group selector. CF variants are generated per member too.
//!   MTProto has no per-user accounts/outbound routing, so it stays a
//!   single tg:// link. A group with no enabled members yields no
//!   variant for that inbound (fail-closed).
//! - Gating (enabled / sub_enabled / expiry / traffic) is the caller's
//!   job via `check()`; link building itself is unconditional so the panel
//!   can export links for any user.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::{
    valid_front_domain, variant_credential, Inbound, Outbound, State, User,
    DEFAULT_FRONT_SNI,
};
use crate::singbox::fingerprint_colon;
use crate::util;

#[derive(Clone, Debug)]
pub struct Link {
    pub remark: String,
    pub url: String,
    pub singbox: J,
    pub clash: String,
}

fn link_host(state: &State, inbound: &Inbound) -> String {
    if !state.settings.host.is_empty() {
        state.settings.host.clone()
    } else if !state.public_host.is_empty() {
        state.public_host.clone()
    } else if !inbound.host.is_empty() {
        inbound.host.clone()
    } else {
        "127.0.0.1".to_string()
    }
}

fn link_sni(state: &State, inbound: &Inbound, host: &str) -> String {
    if inbound.protocol == "vless-reality" {
        // Reality dest SNI must be a real site, never hostname/IP/empty.
        let banned = [
            host,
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
    } else {
        host.to_string()
    }
}

/// Remark for one variant. Empty template: "inbound · outbound".
/// Template with {outbound}: rendered with this member's name.
/// Template without {outbound}: rendered, plus " · outbound" appended
/// when several members would otherwise share one remark.
fn remark_for(
    state: &State,
    user: &User,
    inbound: &Inbound,
    outbound: Option<&Outbound>,
    variant_count: usize,
) -> String {
    let outbound_name = outbound.map(|o| o.name.as_str()).unwrap_or("Direct");
    let template = state.settings.remark_template.trim();
    if template.is_empty() {
        return match outbound {
            Some(_) => format!("{} · {}", inbound.name, outbound_name),
            None => inbound.name.clone(),
        };
    }
    let remark = template
        .replace("{user}", &user.name)
        .replace("{outbound}", outbound_name)
        .replace("{inbound}", &inbound.name);
    let remark = if remark.trim().is_empty() {
        inbound.name.clone()
    } else {
        remark
    };
    if outbound.is_some() && variant_count > 1 && !template.contains("{outbound}") {
        format!("{} · {}", remark, outbound_name)
    } else {
        remark
    }
}

fn query(pairs: &[(&str, String)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", k, util::pct_encode_query(v)))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn host_for_url(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

fn yaml_str(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// One link for one inbound + one attached outbound variant.
/// `cf_host` set => Cloudflare variant (ws inbounds only, host:443,
/// valid CF cert, no pcs/pin and no allowInsecure anywhere).
fn build_link(
    state: &State,
    user: &User,
    inbound: &Inbound,
    cf_host: Option<&str>,
    outbound: Option<&Outbound>,
    variant_count: usize,
) -> Link {
    // Distinct derived credential per outbound (see model); the raw
    // user uuid is only used when there is no group at all (legacy).
    let cred = match outbound {
        Some(o) => variant_credential(user, o),
        None => user.uuid.clone(),
    };
    let is_cf = cf_host.is_some();
    let host = cf_host
        .map(|h| h.to_string())
        .unwrap_or_else(|| link_host(state, inbound));
    let port: u16 = if is_cf { 443 } else { inbound.port };
    let sni = if is_cf {
        host.clone()
    } else {
        link_sni(state, inbound, &host)
    };
    let base_remark = remark_for(state, user, inbound, outbound, variant_count);
    let remark = if is_cf {
        format!("{} · CF", base_remark)
    } else {
        base_remark
    };
    let tag = match (outbound, is_cf) {
        (Some(o), true) => format!("in-{}-{}-cf", inbound.id, o.id),
        (Some(o), false) => format!("in-{}-{}", inbound.id, o.id),
        (None, true) => format!("in-{}-cf", inbound.id),
        (None, false) => format!("in-{}", inbound.id),
    };
    let fingerprint = if state.settings.fingerprint.is_empty() {
        "chrome".to_string()
    } else {
        state.settings.fingerprint.clone()
    };
    let pin = if is_cf { String::new() } else { inbound.cert_fingerprint.clone() };
    let ws_path = if inbound.path.is_empty() { "/".to_string() } else { inbound.path.clone() };
    let ws_host = if is_cf {
        host.clone()
    } else if !inbound.host.is_empty() {
        inbound.host.clone()
    } else {
        sni.clone()
    };
    let grpc_service = if inbound.service_name.is_empty() {
        "grpc".to_string()
    } else {
        inbound.service_name.clone()
    };
    let frag = util::pct_encode(&remark);
    let h = host_for_url(&host);

    // TLS client block for sing-box outbound JSON.
    let tls_json = |alpn: Option<&str>| -> J {
        let mut pairs: Vec<(&str, J)> = vec![
            ("enabled", b(true)),
            ("server_name", s(&sni)),
            (
                "utls",
                obj(vec![("enabled", b(true)), ("fingerprint", s(&fingerprint))]),
            ),
        ];
        if let Some(a) = alpn {
            pairs.push(("alpn", arr(vec![s(a)])));
        }
        if !is_cf && !inbound.cert_pem.trim().is_empty() {
            pairs.push(("certificate", arr(vec![s(&inbound.cert_pem)])));
        }
        // No insecure fallback ever: without a cert the client verifies
        // normally (sync generates the cert + pcs pin for share links).
        obj(pairs)
    };
    let ws_transport = || -> J {
        obj(vec![
            ("type", s("ws")),
            ("path", s(&ws_path)),
            ("headers", obj(vec![("Host", s(&ws_host))])),
        ])
    };
    let (url, singbox, clash) = match inbound.protocol.as_str() {
        "vless-reality" => {
            let flow = {
                let f = inbound.extra.get_str("flow");
                if !f.is_empty() { f.to_string() } else { state.settings.flow.clone() }
            };
            let url = format!(
                "vless://{}@{}:{}{}#{}",
                cred,
                h,
                port,
                query(&[
                    ("encryption", "none".to_string()),
                    ("security", "reality".to_string()),
                    ("sni", sni.clone()),
                    ("fp", fingerprint.clone()),
                    ("pbk", inbound.extra.get_str("reality_public").to_string()),
                    ("sid", inbound.extra.get_str("short_id").to_string()),
                    ("type", "tcp".to_string()),
                    ("flow", flow.clone()),
                ]),
                frag
            );
            let mut tls_pairs: Vec<(&str, J)> = vec![
                ("enabled", b(true)),
                ("server_name", s(&sni)),
                (
                    "utls",
                    obj(vec![("enabled", b(true)), ("fingerprint", s(&fingerprint))]),
                ),
                (
                    "reality",
                    obj(vec![
                        ("enabled", b(true)),
                        ("public_key", s(inbound.extra.get_str("reality_public"))),
                        ("short_id", s(inbound.extra.get_str("short_id"))),
                    ]),
                ),
            ];
            let _ = &mut tls_pairs;
            let mut sb: Vec<(&str, J)> = vec![
                ("type", s("vless")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&cred)),
                ("tls", obj(tls_pairs)),
            ];
            if !flow.is_empty() {
                sb.push(("flow", s(&flow)));
            }
            let clash = format!(
                "- name: {}\n  type: vless\n  server: {}\n  port: {}\n  uuid: {}\n  udp: true\n  tls: true\n  flow: {}\n  servername: {}\n  client-fingerprint: {}\n  reality-opts:\n    public-key: {}\n    short-id: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&flow),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                yaml_str(inbound.extra.get_str("reality_public")),
                yaml_str(inbound.extra.get_str("short_id")),
            );
            (url, obj(sb), clash)
        }
        "vless-ws" | "vless-grpc" => {
            let is_ws = inbound.protocol == "vless-ws";
            // Order: type&security&host&path&sni&fp&pcs&encryption
            let mut pairs: Vec<(&str, String)> = vec![
                ("type", if is_ws { "ws" } else { "grpc" }.to_string()),
                ("security", "tls".to_string()),
            ];
            if is_ws {
                pairs.push(("host", ws_host.clone()));
                pairs.push(("path", ws_path.clone()));
            } else {
                pairs.push(("serviceName", grpc_service.clone()));
            }
            pairs.push(("sni", sni.clone()));
            pairs.push(("fp", fingerprint.clone()));
            pairs.push(("pcs", pin.clone()));
            pairs.push(("encryption", "none".to_string()));
            let url = format!("vless://{}@{}:{}{}#{}", cred, h, port, query(&pairs), frag);
            let transport = if is_ws {
                ws_transport()
            } else {
                obj(vec![("type", s("grpc")), ("service_name", s(&grpc_service))])
            };
            let sb = obj(vec![
                ("type", s("vless")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&cred)),
                ("tls", tls_json(None)),
                ("transport", transport),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: vless\n  server: {}\n  port: {}\n  uuid: {}\n  udp: true\n  tls: true\n  servername: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            if is_ws {
                clash.push_str(&format!(
                    "  network: ws\n  ws-opts:\n    path: {}\n    headers:\n      Host: {}\n",
                    yaml_str(&ws_path),
                    yaml_str(&ws_host)
                ));
            } else {
                clash.push_str(&format!(
                    "  network: grpc\n  grpc-opts:\n    grpc-service-name: {}\n",
                    yaml_str(&grpc_service)
                ));
            }
            (url, sb, clash)
        }
        "vmess-ws" | "vmess-tcp" => {
            let is_ws = inbound.protocol == "vmess-ws";
            let mut vmess_pairs: Vec<(&str, J)> = vec![
                ("v", s("2")),
                ("ps", s(&remark)),
                ("add", s(&host)),
                ("port", s(&port.to_string())),
                ("id", s(&cred)),
                ("aid", s("0")),
                ("scy", s("auto")),
                ("net", s(if is_ws { "ws" } else { "tcp" })),
                ("type", s("none")),
                ("host", s(if is_ws { &ws_host } else { "" })),
                ("path", s(if is_ws { &ws_path } else { "" })),
                ("tls", s(if is_ws { "tls" } else { "" })),
                ("sni", s(if is_ws { &sni } else { "" })),
                ("fp", s(&fingerprint)),
            ];
            if !pin.is_empty() {
                vmess_pairs.push(("pinSHA256", s(&pin)));
            }
            let vmess = obj(vmess_pairs);
            let url = format!("vmess://{}", util::b64_encode(vmess.stringify().as_bytes()));
            let mut sb: Vec<(&str, J)> = vec![
                ("type", s("vmess")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&cred)),
                ("security", s("auto")),
                ("alter_id", n(0)),
            ];
            if is_ws {
                sb.push(("tls", tls_json(None)));
                sb.push(("transport", ws_transport()));
            }
            let mut clash = format!(
                "- name: {}\n  type: vmess\n  server: {}\n  port: {}\n  uuid: {}\n  alterId: 0\n  cipher: auto\n  udp: true\n  tls: {}\n  servername: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                if is_ws { "true" } else { "false" },
                yaml_str(&sni),
                yaml_str(&fingerprint),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            if is_ws {
                clash.push_str(&format!(
                    "  network: ws\n  ws-opts:\n    path: {}\n    headers:\n      Host: {}\n",
                    yaml_str(&ws_path),
                    yaml_str(&ws_host)
                ));
            }
            (url, obj(sb), clash)
        }
        "trojan" => {
            let url = format!(
                "trojan://{}@{}:{}{}#{}",
                util::pct_encode_query(&cred),
                h,
                port,
                query(&[
                    ("type", "tcp".to_string()),
                    ("security", "tls".to_string()),
                    ("sni", sni.clone()),
                    ("fp", fingerprint.clone()),
                    ("pcs", pin.clone()),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("trojan")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("password", s(&cred)),
                ("tls", tls_json(None)),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: trojan\n  server: {}\n  port: {}\n  password: {}\n  udp: true\n  sni: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            (url, sb, clash)
        }
        "shadowsocks" => {
            let method = {
                let m = inbound.extra.get_str("method");
                if m.is_empty() { "aes-256-gcm" } else { m }
            };
            let userinfo = util::b64_encode(format!("{}:{}", method, cred).as_bytes());
            let url = format!("ss://{}@{}:{}#{}", userinfo, h, port, frag);
            let sb = obj(vec![
                ("type", s("shadowsocks")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("method", s(method)),
                ("password", s(&cred)),
            ]);
            let clash = format!(
                "- name: {}\n  type: ss\n  server: {}\n  port: {}\n  cipher: {}\n  password: {}\n  udp: true\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(method),
                yaml_str(&cred),
            );
            (url, sb, clash)
        }
        "anytls" => {
            let url = format!(
                "anytls://{}@{}:{}{}#{}",
                util::pct_encode_query(&cred),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("pcs", pin.clone()),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("anytls")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("password", s(&cred)),
                ("tls", tls_json(None)),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: anytls\n  server: {}\n  port: {}\n  password: {}\n  udp: true\n  sni: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            (url, sb, clash)
        }
        "hysteria2" => {
            let obfs = inbound.extra.get_str("obfs_password").to_string();
            let url = format!(
                "hysteria2://{}@{}:{}{}#{}",
                util::pct_encode_query(&cred),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("pcs", pin.clone()),
                    (
                        "obfs",
                        if obfs.is_empty() { String::new() } else { "salamander".to_string() },
                    ),
                    ("obfs-password", obfs.clone()),
                ]),
                frag
            );
            let mut sb: Vec<(&str, J)> = vec![
                ("type", s("hysteria2")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("password", s(&cred)),
                ("tls", tls_json(Some("h3"))),
            ];
            if !obfs.is_empty() {
                sb.push((
                    "obfs",
                    obj(vec![("type", s("salamander")), ("password", s(&obfs))]),
                ));
            }
            let mut clash = format!(
                "- name: {}\n  type: hysteria2\n  server: {}\n  port: {}\n  password: {}\n  sni: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&sni),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            if !obfs.is_empty() {
                clash.push_str(&format!("  obfs: salamander\n  obfs-password: {}\n", yaml_str(&obfs)));
            }
            (url, obj(sb), clash)
        }
        "tuic" => {
            let cc = {
                let v = inbound.extra.get_str("congestion_control");
                if v.is_empty() { "bbr".to_string() } else { v.to_string() }
            };
            let url = format!(
                "tuic://{}:{}@{}:{}{}#{}",
                cred,
                util::pct_encode_query(&cred),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("congestion_control", cc.clone()),
                    ("alpn", "h3".to_string()),
                    ("pcs", pin.clone()),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("tuic")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&cred)),
                ("password", s(&cred)),
                ("congestion_control", s(&cc)),
                ("tls", tls_json(Some("h3"))),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: tuic\n  server: {}\n  port: {}\n  uuid: {}\n  password: {}\n  sni: {}\n  congestion-controller: {}\n  alpn: [h3]\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&cred),
                yaml_str(&cred),
                yaml_str(&sni),
                yaml_str(&cc),
                "false",
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            (url, sb, clash)
        }
        "mtproto" => {
            // tg link only: no sing-box/clash representation.
            let server = if !state.settings.host.is_empty() {
                state.settings.host.clone()
            } else {
                host.clone()
            };
            (inbound.tg_link(&server), J::Null, String::new())
        }
        _ => (String::new(), J::Null, String::new()),
    };

    Link { remark, url, singbox, clash }
}

/// Links with an explicit CF hostname (None = no CF variants).
/// One variant per enabled member of the user's effective group for
/// each enabled inbound, plus a CF variant per member for WS inbounds.
pub fn user_links_cf(state: &State, user: &User, cf_hostname: Option<&str>) -> Vec<Link> {
    let cf = cf_hostname.filter(|h| !h.trim().is_empty());
    let mut links = Vec::new();
    for inbound in state.inbounds.iter().filter(|i| i.enabled) {
        if inbound.is_mtproto() {
            // No per-user MTProto accounts, no outbound routing: one link.
            let link = build_link(state, user, inbound, None, None, 1);
            if !link.url.is_empty() {
                links.push(link);
            }
            continue;
        }
        let members: Vec<Option<&Outbound>> = match state.effective_group(user, inbound) {
            Some(group) => state
                .group_members(group)
                .into_iter()
                .map(Some)
                .collect(),
            // No group exists at all: legacy single direct variant.
            None => vec![None],
        };
        // Group with no enabled members => no variants (fail-closed).
        let count = members.len();
        for outbound in members {
            let link = build_link(state, user, inbound, None, outbound, count);
            if !link.url.is_empty() {
                links.push(link);
            }
            if let (Some(host), true) = (cf, inbound.is_ws()) {
                let cf_link = build_link(state, user, inbound, Some(host), outbound, count);
                if !cf_link.url.is_empty() {
                    links.push(cf_link);
                }
            }
        }
    }
    links
}

/// Links, auto-detecting the Cloudflare Tunnel hostname via services.
pub fn user_links(state: &State, user: &User) -> Vec<Link> {
    let cf = crate::services::cloudflared_hostname(state);
    user_links_cf(state, user, cf.as_deref())
}

/// Render with an explicit CF hostname (None = no CF variants).
pub fn render_cf(state: &State, user: &User, format: &str, cf_hostname: Option<&str>) -> String {
    let links = user_links_cf(state, user, cf_hostname);
    match format {
        "plain" => links
            .iter()
            .map(|l| l.url.clone())
            .collect::<Vec<String>>()
            .join("\n"),
        "singbox" => {
            let links: Vec<&Link> = links
                .iter()
                .filter(|l| !matches!(l.singbox, J::Null))
                .collect();
            let tags: Vec<String> = links
                .iter()
                .map(|l| l.singbox.get_str("tag").to_string())
                .collect();
            let mut outbounds: Vec<J> = vec![obj(vec![
                ("type", s("selector")),
                ("tag", s("proxy")),
                ("outbounds", arr(tags.iter().map(|t| s(t)).collect())),
                ("interrupt_exist_connections", b(false)),
            ])];
            outbounds.extend(links.iter().map(|l| l.singbox.clone()));
            outbounds.push(obj(vec![("type", s("direct")), ("tag", s("direct"))]));
            obj(vec![
                ("log", obj(vec![("level", s("info")), ("timestamp", b(true))])),
                (
                    "inbounds",
                    arr(vec![obj(vec![
                        ("type", s("mixed")),
                        ("tag", s("mixed-in")),
                        ("listen", s("127.0.0.1")),
                        ("listen_port", n(2080)),
                    ])]),
                ),
                ("outbounds", arr(outbounds)),
                ("route", obj(vec![("final", s("proxy"))])),
            ])
            .pretty()
        }
        "clash" => {
            let links: Vec<&Link> =
                links.iter().filter(|l| !l.clash.is_empty()).collect();
            let mut out = String::from("proxies:\n");
            for link in &links {
                out.push_str(&link.clash);
            }
            out.push_str("proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n");
            for link in &links {
                out.push_str(&format!("      - {}\n", yaml_str(&link.remark)));
            }
            out.push_str("rules:\n  - MATCH,PROXY\n");
            out
        }
        // "base64" and anything unknown: base64 of plain links.
        _ => {
            let plain = links
                .iter()
                .map(|l| l.url.clone())
                .collect::<Vec<String>>()
                .join("\n");
            util::b64_encode(plain.as_bytes())
        }
    }
}

/// Render a subscription. `cf` None falls back to
/// services::cloudflared_hostname(state) (see module docs).
pub fn render(state: &State, user: &User, format: &str, cf: Option<&str>) -> String {
    match cf {
        Some(host) => render_cf(state, user, format, Some(host)),
        None => {
            let detected = crate::services::cloudflared_hostname(state);
            render_cf(state, user, format, detected.as_deref())
        }
    }
}

/// Resolve a sub token or user uuid and report whether the sub is usable.
/// Never echoes the token/uuid back.
pub fn check(state: &State, token_or_uuid: &str) -> J {
    let user = state.users.iter().find(|u| {
        (!u.sub_token.is_empty() && u.sub_token == token_or_uuid) || u.uuid == token_or_uuid
    });
    match user {
        None => obj(vec![
            ("ok", b(false)),
            ("found", b(false)),
            ("error", s("unknown subscription token")),
        ]),
        Some(u) => {
            let expired = u.expired();
            let exceeded = u.traffic_exceeded();
            let ok = u.enabled && u.sub_enabled && !expired && !exceeded;
            let error = if ok {
                String::new()
            } else if !u.enabled {
                "user disabled".to_string()
            } else if !u.sub_enabled {
                "subscription disabled".to_string()
            } else if expired {
                "subscription expired".to_string()
            } else {
                "traffic limit exceeded".to_string()
            };
            obj(vec![
                ("ok", b(ok)),
                ("found", b(true)),
                ("user_id", s(&u.id)),
                ("name", s(&u.name)),
                ("enabled", b(u.enabled)),
                ("sub_enabled", b(u.sub_enabled)),
                ("expired", b(expired)),
                ("traffic_exceeded", b(exceeded)),
                ("used_bytes", n(u.used_bytes)),
                ("traffic_limit_bytes", n(u.traffic_limit_bytes)),
                ("expiry_unix", n(u.expiry_unix)),
                ("error", s(&error)),
            ])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Inbound;

    fn sample() -> (State, User) {
        let mut st = State::default_state();
        st.settings.host = "nl.example.com".to_string();
        st.settings.remark_template = "🔥 {user} · {inbound} · {outbound}".to_string();
        let user = User {
            id: "u1".to_string(),
            name: "Mahdi".to_string(),
            uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            sub_token: "tok123".to_string(),
            ..User::default()
        };
        st.users.push(user.clone());
        st.inbounds.push(Inbound {
            id: "ws".to_string(),
            name: "WS 🚀".to_string(),
            protocol: "vless-ws".to_string(),
            port: 8443,
            sni: "cdn.example.com".to_string(),
            path: "/ws".to_string(),
            host: "cdn.example.com".to_string(),
            cert_fingerprint: "aabbcc".to_string(),
            ..Inbound::default()
        });
        st.inbounds.push(Inbound {
            id: "vm".to_string(),
            name: "VMess".to_string(),
            protocol: "vmess-ws".to_string(),
            port: 8444,
            sni: "cdn.example.com".to_string(),
            path: "/vm".to_string(),
            cert_fingerprint: "ddeeff".to_string(),
            ..Inbound::default()
        });
        (st, user)
    }

    #[test]
    fn link_pin_and_emoji_remark() {
        let (st, user) = sample();
        let links = user_links_cf(&st, &user, None);
        assert_eq!(links.len(), 2);
        let ws = &links[0];
        assert_eq!(ws.remark, "🔥 Mahdi · WS 🚀 · Direct");
        // Variant credential: derived from user uuid + outbound id,
        // never the raw user uuid.
        let direct = st.find_outbound("direct").unwrap();
        let cred = variant_credential(&user, direct);
        assert_ne!(cred, user.uuid);
        assert!(ws.url.starts_with(&format!("vless://{}@nl.example.com:8443?", cred)), "{}", ws.url);
        assert_eq!(ws.singbox.get_str("uuid"), cred);
        assert!(ws.clash.contains(&cred), "{}", ws.clash);
        // Exact param order: type&security&host&path&sni&fp&pcs&encryption
        assert!(
            ws.url.contains(
                "?type=ws&security=tls&host=cdn.example.com&path=%2Fws&sni=cdn.example.com&fp=chrome&pcs=aabbcc&encryption=none#"
            ),
            "{}",
            ws.url
        );
        assert!(!ws.url.contains("pinSHA256"), "{}", ws.url);
        assert!(!ws.url.contains("allowInsecure"), "{}", ws.url);
        assert!(!ws.url.contains("insecure"), "{}", ws.url);
        // Emoji remark percent-encoded in fragment, verbatim in remark field.
        assert!(ws.url.contains("%F0%9F%94%A5"), "{}", ws.url);
        assert!(ws.clash.contains("fingerprint: \"AA:BB:CC\""), "{}", ws.clash);
        assert_eq!(ws.singbox.get_str("type"), "vless");
    }

    #[test]
    fn vmess_link_decodes() {
        let (st, user) = sample();
        let links = user_links_cf(&st, &user, None);
        let vm = links.iter().find(|l| l.url.starts_with("vmess://")).unwrap();
        let decoded = util::b64_decode(vm.url.trim_start_matches("vmess://")).unwrap();
        let j = J::parse(std::str::from_utf8(&decoded).unwrap()).unwrap();
        assert_eq!(j.get_str("add"), "nl.example.com");
        assert_eq!(j.get_str("port"), "8444");
        assert_eq!(
            j.get_str("id"),
            variant_credential(&user, st.find_outbound("direct").unwrap())
        );
        assert_eq!(j.get_str("net"), "ws");
        assert_eq!(j.get_str("tls"), "tls");
        assert_eq!(j.get_str("pinSHA256"), "ddeeff");
        assert!(j.get_str("ps").contains("🔥"));
    }

    #[test]
    fn cf_variant_and_render_formats() {
        let (st, user) = sample();
        let links = user_links_cf(&st, &user, Some("abc.trycloudflare.com"));
        // 2 base + 2 CF (both ws).
        assert_eq!(links.len(), 4);
        let cf = links.iter().find(|l| l.remark.ends_with("· CF")).unwrap();
        assert!(cf.url.contains("@abc.trycloudflare.com:443"), "{}", cf.url);
        assert!(!cf.url.contains("pinSHA256"), "{}", cf.url);
        assert!(!cf.url.contains("pcs="), "{}", cf.url);
        assert!(!cf.url.contains("insecure"), "{}", cf.url);
        assert!(cf.url.contains("host=abc.trycloudflare.com"), "{}", cf.url);
        assert!(cf.url.contains("sni=abc.trycloudflare.com"), "{}", cf.url);
        assert!(cf.url.contains("path=%2Fws"), "{}", cf.url);

        let plain = render_cf(&st, &user, "plain", None);
        assert_eq!(plain.lines().count(), 2);
        let b64 = render_cf(&st, &user, "base64", None);
        assert_eq!(
            String::from_utf8(util::b64_decode(&b64).unwrap()).unwrap(),
            plain
        );
        let singbox = J::parse(&render_cf(&st, &user, "singbox", None)).unwrap();
        assert_eq!(singbox.get_arr("outbounds").len(), 4); // selector + 2 + direct
        // CF vmess variant carries no pinSHA256 field at all.
        let cf_vm = links
            .iter()
            .find(|l| l.remark.ends_with("· CF") && l.url.starts_with("vmess://"))
            .unwrap();
        let decoded = util::b64_decode(cf_vm.url.trim_start_matches("vmess://")).unwrap();
        let j = J::parse(std::str::from_utf8(&decoded).unwrap()).unwrap();
        assert!(j.get("pinSHA256").is_none(), "{}", j.stringify());
        assert!(!cf_vm.clash.contains("\n  fingerprint:"), "{}", cf_vm.clash);
        assert!(!cf_vm.singbox.stringify().contains("certificate"), "{}", cf_vm.singbox.stringify());

        let clash = render_cf(&st, &user, "clash", None);
        assert!(clash.contains("proxy-groups:"));
        assert!(clash.contains("🔥 Mahdi"));
    }

    #[test]
    fn no_pin_no_pcs_no_insecure_any_protocol() {
        let (mut st, user) = sample();
        for proto in ["vless-ws", "vless-grpc", "trojan", "anytls", "hysteria2", "tuic"] {
            st.inbounds.push(Inbound {
                id: format!("x-{}", proto),
                name: proto.to_string(),
                protocol: proto.to_string(),
                port: 9000,
                sni: "cdn.example.com".to_string(),
                path: "/ws".to_string(),
                cert_fingerprint: String::new(),
                ..Inbound::default()
            });
        }
        for link in user_links_cf(&st, &user, None) {
            if link.url.starts_with("vmess://") {
                continue; // vmess JSON keeps format-specific pinSHA256 field
            }
            assert!(!link.url.contains("pinSHA256"), "{}", link.url);
            assert!(!link.url.contains("allowInsecure"), "{}", link.url);
            assert!(!link.url.contains("insecure"), "{}", link.url);
        }
        // The no-fingerprint ws inbound omits pcs entirely.
        let links = user_links_cf(&st, &user, None);
        let bare = links.iter().find(|l| l.remark.contains("vless-ws")).unwrap();
        assert!(!bare.url.contains("pcs="), "{}", bare.url);
        // With a fingerprint, every TLS protocol carries pcs=.
        for i in &mut st.inbounds {
            i.cert_fingerprint = "cafe01".to_string();
        }
        for link in user_links_cf(&st, &user, None) {
            if link.url.starts_with("vmess://") {
                continue;
            }
            assert!(link.url.contains("pcs=cafe01"), "{}", link.url);
        }
    }

    #[test]
    fn reality_sni_never_hostname_or_ip() {
        let (mut st, user) = sample();
        for bad in ["", "127.0.0.1", "localhost", "nl.example.com"] {
            st.inbounds = vec![Inbound {
                id: "r".to_string(),
                name: "R".to_string(),
                protocol: "vless-reality".to_string(),
                port: 443,
                sni: bad.to_string(),
                host: "nl.example.com".to_string(),
                ..Inbound::default()
            }];
            let links = user_links_cf(&st, &user, None);
            assert!(
                links[0].url.contains("sni=www.microsoft.com"),
                "sni={:?} url={}",
                bad,
                links[0].url
            );
        }
    }

    #[test]
    fn mtproto_tg_link_in_plain_not_json() {
        let (mut st, user) = sample();
        let mut ib = Inbound {
            id: "tg".to_string(),
            name: "TG".to_string(),
            protocol: "mtproto".to_string(),
            port: 8445,
            sni: "www.microsoft.com".to_string(),
            ..Inbound::default()
        };
        ib.extra.set(
            "mtproto_secret",
            s("ee0123456789abcdef0123456789abcdef7777772e6d6963726f736f66742e636f6d"),
        );
        st.inbounds.push(ib);
        let plain = render_cf(&st, &user, "plain", None);
        assert!(
            plain.contains(
                "tg://proxy?server=nl.example.com&port=8445&secret=ee0123456789abcdef0123456789abcdef7777772e6d6963726f736f66742e636f6d"
            ),
            "{}",
            plain
        );
        let b64 = render_cf(&st, &user, "base64", None);
        assert!(String::from_utf8(util::b64_decode(&b64).unwrap())
            .unwrap()
            .contains("tg://proxy?"));
        let singbox = render_cf(&st, &user, "singbox", None);
        assert!(!singbox.contains("tg://"), "{}", singbox);
        assert!(!singbox.contains("mtproto"), "{}", singbox);
        let clash = render_cf(&st, &user, "clash", None);
        assert!(!clash.contains("tg://"), "{}", clash);
        // No CF variant for mtproto.
        let links = user_links_cf(&st, &user, Some("abc.trycloudflare.com"));
        assert_eq!(links.iter().filter(|l| l.url.starts_with("tg://")).count(), 1);
    }

    #[test]
    fn one_variant_per_attached_outbound_all_formats() {
        use crate::model::{Group, Outbound};
        let (mut st, mut user) = sample();
        st.settings.remark_template = String::new(); // default naming
        st.inbounds.retain(|i| i.id == "ws");
        st.outbounds.push(Outbound {
            id: "socks1".to_string(),
            name: "Socks NL".to_string(),
            kind: "socks".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1080,
            ..Outbound::default()
        });
        st.outbounds.push(Outbound {
            id: "off".to_string(),
            name: "Disabled".to_string(),
            kind: "socks".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1081,
            enabled: false,
            ..Outbound::default()
        });
        st.groups.push(Group {
            id: "user-u1".to_string(),
            name: "user-u1".to_string(),
            strategy: "selector".to_string(),
            members: vec!["direct".into(), "socks1".into(), "off".into()],
            selected: "direct".into(),
        });
        user.outbound_group = "user-u1".to_string();
        st.users[0].outbound_group = "user-u1".to_string();

        // 2 enabled members x (direct + CF) = 4; disabled member absent.
        let links = user_links_cf(&st, &user, Some("edge.example.com"));
        assert_eq!(links.len(), 4, "{:?}", links.iter().map(|l| &l.remark).collect::<Vec<_>>());
        let remarks: Vec<&str> = links.iter().map(|l| l.remark.as_str()).collect();
        assert_eq!(
            remarks,
            vec![
                "WS 🚀 · Direct",
                "WS 🚀 · Direct · CF",
                "WS 🚀 · Socks NL",
                "WS 🚀 · Socks NL · CF"
            ]
        );
        // Distinct credentials per outbound; CF twin shares its member's.
        let cred_of = |l: &Link| {
            l.url
                .trim_start_matches("vless://")
                .split('@')
                .next()
                .unwrap()
                .to_string()
        };
        assert_ne!(cred_of(&links[0]), cred_of(&links[2]));
        assert_eq!(cred_of(&links[0]), cred_of(&links[1]));
        assert_eq!(cred_of(&links[2]), cred_of(&links[3]));
        assert_ne!(cred_of(&links[0]), user.uuid);
        // CF variants: no pcs, no allowInsecure, in any format.
        for l in links.iter().filter(|l| l.remark.ends_with("· CF")) {
            assert!(!l.url.contains("pcs="), "{}", l.url);
            assert!(!l.url.contains("allowInsecure"), "{}", l.url);
            assert!(!l.clash.contains("\n  fingerprint:"), "{}", l.clash);
            assert!(!l.singbox.stringify().contains("certificate"));
        }
        // All render formats carry both variants.
        let plain = render_cf(&st, &user, "plain", Some("edge.example.com"));
        assert_eq!(plain.lines().count(), 4);
        let b64 = render_cf(&st, &user, "base64", Some("edge.example.com"));
        assert_eq!(String::from_utf8(util::b64_decode(&b64).unwrap()).unwrap(), plain);
        let sb = J::parse(&render_cf(&st, &user, "singbox", Some("edge.example.com"))).unwrap();
        let tags: Vec<String> = sb
            .get_arr("outbounds")
            .iter()
            .map(|o| o.get_str("tag").to_string())
            .collect();
        assert!(tags.contains(&"in-ws-direct".to_string()), "{:?}", tags);
        assert!(tags.contains(&"in-ws-socks1-cf".to_string()), "{:?}", tags);
        let clash = render_cf(&st, &user, "clash", Some("edge.example.com"));
        assert!(clash.contains("WS 🚀 · Socks NL"), "{}", clash);
        assert!(clash.contains("WS 🚀 · Direct · CF"), "{}", clash);

        // Group with no enabled members: no variants (fail-closed).
        st.groups.last_mut().unwrap().members = vec!["off".into()];
        assert!(user_links_cf(&st, &user, None).is_empty());
    }

    #[test]
    fn check_token() {
        let (st, _user) = sample();
        let ok = check(&st, "tok123");
        assert!(ok.get_bool("ok"));
        assert!(!ok.stringify().contains("tok123"));
        let bad = check(&st, "nope");
        assert!(!bad.get_bool("ok"));
        assert!(!bad.get_bool("found"));
    }
}
