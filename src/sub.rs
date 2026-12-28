//! Subscription links and rendering (base64 / plain / singbox / clash).
//!
//! - Remark template placeholders: {user} {outbound} {inbound}; empty
//!   template (or empty result) falls back to the inbound name. Emoji in
//!   remarks are kept verbatim and percent-encoded in link fragments.
//! - TLS links carry `pinSHA256=<lowercase hex cert fingerprint>` and no
//!   allowInsecure flag when a fingerprint is known. Only when no cert
//!   fingerprint exists yet do links fall back to insecure flags
//!   (allowInsecure=1 / insecure=1), because the self-signed cert cannot
//!   be verified otherwise — run sync first to generate certs.
//! - Link host: settings.host, else state.public_host, else inbound.host,
//!   else 127.0.0.1. Link port is always the inbound's own port.
//! - `user_links` asks services::cloudflared_hostname(state) for the CF variant;
//!   `render(..., cf)` uses the passed hostname, and `None` also falls
//!   back to services::cloudflared_hostname(state). Use `user_links_cf` with an
//!   explicit Option when "no CF variant" must be forced via render_cf.
//! - Gating (enabled / sub_enabled / expiry / traffic) is the caller's
//!   job via `check()`; link building itself is unconditional so the panel
//!   can export links for any user.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::{Inbound, State, User};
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
    let usable = |s: &str| !s.is_empty() && s != "127.0.0.1" && s != "localhost";
    if usable(&inbound.sni) {
        inbound.sni.clone()
    } else if usable(&state.settings.sni) {
        state.settings.sni.clone()
    } else if inbound.protocol.contains("reality") {
        // Reality dest SNI must be a real site, never the link host/IP.
        "www.microsoft.com".to_string()
    } else {
        host.to_string()
    }
}

/// Display name of the outbound a user would exit through on this inbound:
/// the effective group's selected member, else the group name.
fn outbound_display(state: &State, user: &User, inbound: &Inbound) -> String {
    let group = state
        .find_group(&user.outbound_group)
        .or_else(|| state.find_group(&inbound.outbound_group))
        .or_else(|| state.default_group());
    match group {
        Some(g) => {
            if let Some(o) = state.find_outbound(&g.selected) {
                o.name.clone()
            } else if let Some(first) = g.members.first().and_then(|m| state.find_outbound(m)) {
                if g.strategy == "selector" {
                    first.name.clone()
                } else {
                    g.name.clone()
                }
            } else {
                g.name.clone()
            }
        }
        None => "Direct".to_string(),
    }
}

fn remark_for(state: &State, user: &User, inbound: &Inbound) -> String {
    let template = state.settings.remark_template.trim();
    if template.is_empty() {
        return inbound.name.clone();
    }
    let remark = template
        .replace("{user}", &user.name)
        .replace("{outbound}", &outbound_display(state, user, inbound))
        .replace("{inbound}", &inbound.name);
    if remark.trim().is_empty() {
        inbound.name.clone()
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

/// One link for one inbound. `cf_host` set => Cloudflare variant
/// (ws inbounds only, host:443, valid CF cert, no pinning).
fn build_link(state: &State, user: &User, inbound: &Inbound, cf_host: Option<&str>) -> Link {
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
    let remark = if is_cf {
        format!("{} · CF", remark_for(state, user, inbound))
    } else {
        remark_for(state, user, inbound)
    };
    let tag = if is_cf {
        format!("in-{}-cf", inbound.id)
    } else {
        format!("in-{}", inbound.id)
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
        } else if !is_cf && pin.is_empty() && inbound.needs_tls() {
            pairs.push(("insecure", b(true)));
        }
        obj(pairs)
    };
    let ws_transport = || -> J {
        obj(vec![
            ("type", s("ws")),
            ("path", s(&ws_path)),
            ("headers", obj(vec![("Host", s(&ws_host))])),
        ])
    };
    let insecure_pair = |key: &'static str| -> (&'static str, String) {
        if pin.is_empty() && !is_cf {
            (key, "1".to_string())
        } else {
            (key, String::new())
        }
    };

    let (url, singbox, clash) = match inbound.protocol.as_str() {
        "vless-reality" => {
            let flow = {
                let f = inbound.extra.get_str("flow");
                if !f.is_empty() { f.to_string() } else { state.settings.flow.clone() }
            };
            let url = format!(
                "vless://{}@{}:{}{}#{}",
                user.uuid,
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
                ("uuid", s(&user.uuid)),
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
                yaml_str(&user.uuid),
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
            let mut pairs: Vec<(&str, String)> = vec![
                ("encryption", "none".to_string()),
                ("security", "tls".to_string()),
                ("sni", sni.clone()),
                ("fp", fingerprint.clone()),
                ("type", if is_ws { "ws" } else { "grpc" }.to_string()),
            ];
            if is_ws {
                pairs.push(("host", ws_host.clone()));
                pairs.push(("path", ws_path.clone()));
            } else {
                pairs.push(("serviceName", grpc_service.clone()));
            }
            pairs.push(("pinSHA256", pin.clone()));
            pairs.push(insecure_pair("allowInsecure"));
            let url = format!("vless://{}@{}:{}{}#{}", user.uuid, h, port, query(&pairs), frag);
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
                ("uuid", s(&user.uuid)),
                ("tls", tls_json(None)),
                ("transport", transport),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: vless\n  server: {}\n  port: {}\n  uuid: {}\n  udp: true\n  tls: true\n  servername: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&user.uuid),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                if pin.is_empty() && !is_cf { "true" } else { "false" },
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
            let vmess = obj(vec![
                ("v", s("2")),
                ("ps", s(&remark)),
                ("add", s(&host)),
                ("port", s(&port.to_string())),
                ("id", s(&user.uuid)),
                ("aid", s("0")),
                ("scy", s("auto")),
                ("net", s(if is_ws { "ws" } else { "tcp" })),
                ("type", s("none")),
                ("host", s(if is_ws { &ws_host } else { "" })),
                ("path", s(if is_ws { &ws_path } else { "" })),
                ("tls", s(if is_ws { "tls" } else { "" })),
                ("sni", s(if is_ws { &sni } else { "" })),
                ("fp", s(&fingerprint)),
                ("pinSHA256", s(&pin)),
            ]);
            let url = format!("vmess://{}", util::b64_encode(vmess.stringify().as_bytes()));
            let mut sb: Vec<(&str, J)> = vec![
                ("type", s("vmess")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&user.uuid)),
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
                yaml_str(&user.uuid),
                if is_ws { "true" } else { "false" },
                yaml_str(&sni),
                yaml_str(&fingerprint),
                if pin.is_empty() && is_ws && !is_cf { "true" } else { "false" },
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
                util::pct_encode_query(&user.uuid),
                h,
                port,
                query(&[
                    ("security", "tls".to_string()),
                    ("sni", sni.clone()),
                    ("type", "tcp".to_string()),
                    ("pinSHA256", pin.clone()),
                    insecure_pair("allowInsecure"),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("trojan")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("password", s(&user.uuid)),
                ("tls", tls_json(None)),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: trojan\n  server: {}\n  port: {}\n  password: {}\n  udp: true\n  sni: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&user.uuid),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                if pin.is_empty() { "true" } else { "false" },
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
            let userinfo = util::b64_encode(format!("{}:{}", method, user.uuid).as_bytes());
            let url = format!("ss://{}@{}:{}#{}", userinfo, h, port, frag);
            let sb = obj(vec![
                ("type", s("shadowsocks")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("method", s(method)),
                ("password", s(&user.uuid)),
            ]);
            let clash = format!(
                "- name: {}\n  type: ss\n  server: {}\n  port: {}\n  cipher: {}\n  password: {}\n  udp: true\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(method),
                yaml_str(&user.uuid),
            );
            (url, sb, clash)
        }
        "anytls" => {
            let url = format!(
                "anytls://{}@{}:{}{}#{}",
                util::pct_encode_query(&user.uuid),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("pinSHA256", pin.clone()),
                    insecure_pair("insecure"),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("anytls")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("password", s(&user.uuid)),
                ("tls", tls_json(None)),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: anytls\n  server: {}\n  port: {}\n  password: {}\n  udp: true\n  sni: {}\n  client-fingerprint: {}\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&user.uuid),
                yaml_str(&sni),
                yaml_str(&fingerprint),
                if pin.is_empty() { "true" } else { "false" },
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
                util::pct_encode_query(&user.uuid),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("pinSHA256", pin.clone()),
                    insecure_pair("insecure"),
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
                ("password", s(&user.uuid)),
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
                yaml_str(&user.uuid),
                yaml_str(&sni),
                if pin.is_empty() { "true" } else { "false" },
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
                user.uuid,
                util::pct_encode_query(&user.uuid),
                h,
                port,
                query(&[
                    ("sni", sni.clone()),
                    ("congestion_control", cc.clone()),
                    ("alpn", "h3".to_string()),
                    ("pinSHA256", pin.clone()),
                    insecure_pair("allow_insecure"),
                ]),
                frag
            );
            let sb = obj(vec![
                ("type", s("tuic")),
                ("tag", s(&tag)),
                ("server", s(&host)),
                ("server_port", n(port as i64)),
                ("uuid", s(&user.uuid)),
                ("password", s(&user.uuid)),
                ("congestion_control", s(&cc)),
                ("tls", tls_json(Some("h3"))),
            ]);
            let mut clash = format!(
                "- name: {}\n  type: tuic\n  server: {}\n  port: {}\n  uuid: {}\n  password: {}\n  sni: {}\n  congestion-controller: {}\n  alpn: [h3]\n  skip-cert-verify: {}\n",
                yaml_str(&remark),
                yaml_str(&host),
                port,
                yaml_str(&user.uuid),
                yaml_str(&user.uuid),
                yaml_str(&sni),
                yaml_str(&cc),
                if pin.is_empty() { "true" } else { "false" },
            );
            if !pin.is_empty() {
                clash.push_str(&format!("  fingerprint: {}\n", yaml_str(&fingerprint_colon(&pin))));
            }
            (url, sb, clash)
        }
        _ => (String::new(), J::Null, String::new()),
    };

    Link { remark, url, singbox, clash }
}

/// Links with an explicit CF hostname (None = no CF variants).
pub fn user_links_cf(state: &State, user: &User, cf_hostname: Option<&str>) -> Vec<Link> {
    let cf = cf_hostname.filter(|h| !h.trim().is_empty());
    let mut links = Vec::new();
    for inbound in state.inbounds.iter().filter(|i| i.enabled) {
        let link = build_link(state, user, inbound, None);
        if !link.url.is_empty() {
            links.push(link);
        }
        if let Some(host) = cf {
            if inbound.is_ws() {
                let cf_link = build_link(state, user, inbound, Some(host));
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
        assert!(ws.url.starts_with("vless://11111111-2222-4333-8444-555555555555@nl.example.com:8443?"));
        assert!(ws.url.contains("pinSHA256=aabbcc"), "{}", ws.url);
        assert!(!ws.url.contains("allowInsecure"), "{}", ws.url);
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
        assert_eq!(j.get_str("id"), user.uuid);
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

        let plain = render_cf(&st, &user, "plain", None);
        assert_eq!(plain.lines().count(), 2);
        let b64 = render_cf(&st, &user, "base64", None);
        assert_eq!(
            String::from_utf8(util::b64_decode(&b64).unwrap()).unwrap(),
            plain
        );
        let singbox = J::parse(&render_cf(&st, &user, "singbox", None)).unwrap();
        assert_eq!(singbox.get_arr("outbounds").len(), 4); // selector + 2 + direct
        let clash = render_cf(&st, &user, "clash", None);
        assert!(clash.contains("proxy-groups:"));
        assert!(clash.contains("🔥 Mahdi"));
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
