//! Plain data model + JSON (de)serialization + validation.
//!
//! Conventions:
//! - `port` fields are `u16` (0 = unset where that makes sense).
//! - Routing is direct attachment, no groups: `User.outbounds` /
//!   `Inbound.outbounds` list attached outbound ids, with
//!   `selected_outbound` (selector default) and `routing_mode`
//!   (`selector`|`urltest`|`fallback`). Effective routing for a
//!   (user, inbound) pair: the user's attachment wins, then the
//!   inbound's, then the `direct` outbound. Lookup helpers accept
//!   ids or names so CLI input can use either; stored values are ids.
//! - Old state files with `groups[]` + `outbound_group` references
//!   are migrated in `State::from_json` (see there); the group
//!   concept does not exist anywhere else.
//! - `Settings.port` is a stored default for new inbounds / panel use; link
//!   generation always uses each inbound's own port.
//! - `State.sandbox` flags sandbox/no-root deployments (informational).

use crate::json::{arr, b, n, obj, s, J};
use crate::util;

pub const PROTOCOLS: &[&str] = &[
    "vless-reality",
    "vless-ws",
    "vless-grpc",
    "vless-xhttp",
    "vmess-ws",
    "vmess-tcp",
    "trojan",
    "shadowsocks",
    "shadowtls",
    "anytls",
    "hysteria2",
    "tuic",
    "mtproto",
];

/// Default Reality dest / MTProto fake-TLS front domain. Reality SNI must
/// be a real site, never our own hostname/IP/empty.
pub const DEFAULT_FRONT_SNI: &str = "www.microsoft.com";

fn is_ip_like(s: &str) -> bool {
    s.contains(':') || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// A usable front domain (Reality dest / fake-TLS domain): a real hostname,
/// not an IP, not localhost, and not one of `banned` (our own hostnames).
pub fn valid_front_domain(s: &str, banned: &[&str]) -> bool {
    let s = s.trim();
    !s.is_empty()
        && !is_ip_like(s)
        && !s.eq_ignore_ascii_case("localhost")
        && util::valid_host(s)
        && !banned.iter().any(|b| !b.is_empty() && s.eq_ignore_ascii_case(b.trim()))
}

/// Random per-outbound WS variant path: `/` + 8..64 URL-safe chars.
pub fn valid_variant_path(p: &str) -> bool {
    p.len() >= 9
        && p.len() <= 65
        && p.starts_with('/')
        && p[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Fake-TLS MTProto secret: `ee` + 32 hex (16 random bytes) + hex(domain).
pub fn mtproto_secret_for(domain: &str, rand32hex: &str) -> String {
    let domain_hex: String = domain.bytes().map(|b| format!("{:02x}", b)).collect();
    format!("ee{}{}", rand32hex, domain_hex)
}

/// The 32-hex random part of a well-formed fake-TLS secret, if any.
pub fn mtproto_secret_rand(secret: &str) -> Option<&str> {
    let s = secret.trim();
    if s.len() > 34
        && s.starts_with("ee")
        && s.chars().all(|c| c.is_ascii_hexdigit())
    {
        Some(&s[2..34])
    } else {
        None
    }
}

pub const OUTBOUND_KINDS: &[&str] = &[
    "direct", "socks", "http", "wireguard", "awg", "openvpn", "xray", "tor", "psiphon", "warp",
];

pub const DNS_KINDS: &[&str] = &["dnstt", "slipstream", "vaydns"];

pub const ROUTING_MODES: &[&str] = &["selector", "urltest", "fallback"];

fn str_list(j: &J, key: &str) -> Vec<String> {
    j.get_arr(key)
        .iter()
        .map(|v| v.as_str().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

fn routing_mode_of(j: &J) -> String {
    let m = j.get_str("routing_mode");
    if m.is_empty() { "selector".to_string() } else { m.to_string() }
}

#[derive(Clone, Debug, PartialEq)]
pub struct User {
    pub id: String,
    pub name: String,
    pub uuid: String,
    pub enabled: bool,
    pub expiry_unix: i64,        // 0 = never
    pub traffic_limit_bytes: i64, // 0 = unlimited
    /// Total counted bytes; always upload_bytes + download_bytes
    /// (kept in sync by add_usage/set_used/reset_usage and on load).
    pub used_bytes: i64,
    pub upload_bytes: i64,
    pub download_bytes: i64,
    pub sub_enabled: bool,
    pub sub_token: String,
    /// Attached outbound ids; empty = inherit the inbound's attachment.
    pub outbounds: Vec<String>,
    /// Selector default; must be one of `outbounds` ("" = first).
    pub selected_outbound: String,
    /// selector|urltest|fallback
    pub routing_mode: String,
    pub created: i64,
}

impl Default for User {
    fn default() -> Self {
        User {
            id: String::new(),
            name: String::new(),
            uuid: String::new(),
            enabled: true,
            expiry_unix: 0,
            traffic_limit_bytes: 0,
            used_bytes: 0,
            upload_bytes: 0,
            download_bytes: 0,
            sub_enabled: true,
            sub_token: String::new(),
            outbounds: Vec::new(),
            selected_outbound: String::new(),
            routing_mode: "selector".to_string(),
            created: 0,
        }
    }
}

impl User {
    pub fn expired(&self) -> bool {
        self.expiry_unix > 0 && self.expiry_unix <= util::now_unix()
    }
    /// Bytes left before the limit (0 = unlimited or exhausted;
    /// distinguish via traffic_limit_bytes).
    pub fn remaining_bytes(&self) -> i64 {
        if self.traffic_limit_bytes > 0 {
            (self.traffic_limit_bytes - self.used_bytes).max(0)
        } else {
            0
        }
    }
    /// Add counted deltas (clash_api upload = client->server,
    /// download = server->client, matching Subscription-Userinfo).
    pub fn add_usage(&mut self, upload: i64, download: i64) {
        self.upload_bytes = self.upload_bytes.saturating_add(upload.max(0));
        self.download_bytes = self.download_bytes.saturating_add(download.max(0));
        self.used_bytes = self.upload_bytes.saturating_add(self.download_bytes);
    }
    pub fn reset_usage(&mut self) {
        self.used_bytes = 0;
        self.upload_bytes = 0;
        self.download_bytes = 0;
    }
    /// Panel sets the total directly: keep the upload split, put
    /// the rest in download (legacy used_bytes-only semantics).
    pub fn set_used(&mut self, total: i64) {
        let total = total.max(0);
        if total < self.upload_bytes {
            self.upload_bytes = 0;
        }
        self.download_bytes = total - self.upload_bytes;
        self.used_bytes = total;
    }
    pub fn traffic_exceeded(&self) -> bool {
        self.traffic_limit_bytes > 0 && self.used_bytes >= self.traffic_limit_bytes
    }
    /// Eligible to be present in the generated sing-box config.
    pub fn active(&self) -> bool {
        self.enabled && !self.expired() && !self.traffic_exceeded() && !self.uuid.is_empty()
    }
    pub fn to_json(&self) -> J {
        obj(vec![
            ("id", s(&self.id)),
            ("name", s(&self.name)),
            ("uuid", s(&self.uuid)),
            ("enabled", b(self.enabled)),
            ("expiry_unix", n(self.expiry_unix)),
            ("traffic_limit_bytes", n(self.traffic_limit_bytes)),
            ("used_bytes", n(self.used_bytes)),
            ("upload_bytes", n(self.upload_bytes)),
            ("download_bytes", n(self.download_bytes)),
            ("sub_enabled", b(self.sub_enabled)),
            ("sub_token", s(&self.sub_token)),
            ("outbounds", arr(self.outbounds.iter().map(|o| s(o)).collect())),
            ("selected_outbound", s(&self.selected_outbound)),
            ("routing_mode", s(&self.routing_mode)),
            ("created", n(self.created)),
        ])
    }
    pub fn from_json(j: &J) -> User {
        let d = User::default();
        User {
            id: j.get_str("id").to_string(),
            name: j.get_str("name").to_string(),
            uuid: j.get_str("uuid").to_string(),
            enabled: j.get("enabled").map(|v| v.as_bool()).unwrap_or(d.enabled),
            // expire_at is the panel-facing alias of expiry_unix.
            expiry_unix: {
                let v = j.get_i64("expiry_unix");
                if v != 0 { v } else { j.get_i64("expire_at") }
            },
            traffic_limit_bytes: j.get_i64("traffic_limit_bytes"),
            // Legacy state has used_bytes only: it becomes download.
            // With a split present the split is authoritative.
            used_bytes: {
                let (up, down) = (j.get_i64("upload_bytes"), j.get_i64("download_bytes"));
                if j.get("upload_bytes").is_some() || j.get("download_bytes").is_some() {
                    up.max(0).saturating_add(down.max(0))
                } else {
                    j.get_i64("used_bytes").max(0)
                }
            },
            upload_bytes: j.get_i64("upload_bytes").max(0),
            download_bytes: {
                let down = j.get_i64("download_bytes");
                if j.get("upload_bytes").is_some() || j.get("download_bytes").is_some() {
                    down.max(0)
                } else {
                    j.get_i64("used_bytes").max(0)
                }
            },
            sub_enabled: j
                .get("sub_enabled")
                .map(|v| v.as_bool())
                .unwrap_or(d.sub_enabled),
            sub_token: j.get_str("sub_token").to_string(),
            outbounds: str_list(j, "outbounds"),
            selected_outbound: j.get_str("selected_outbound").to_string(),
            routing_mode: routing_mode_of(j),
            created: j.get_i64("created"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Inbound {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub port: u16,
    pub enabled: bool,
    pub sni: String,
    pub path: String,
    pub service_name: String,
    pub host: String,
    /// Attached outbound ids; empty = fall back to `direct`.
    pub outbounds: Vec<String>,
    /// Selector default; must be one of `outbounds` ("" = first).
    pub selected_outbound: String,
    /// selector|urltest|fallback
    pub routing_mode: String,
    /// Lowercase hex SHA-256 of the cert DER ("" if no cert yet).
    pub cert_fingerprint: String,
    pub cert_pem: String,
    pub cert_key_pem: String,
    /// Protocol extras. Reality keys live here:
    /// reality_private / reality_public / short_id. Also: method (ss),
    /// flow, obfs_password (hysteria2), congestion_control (tuic).
    pub extra: J,
}

impl Default for Inbound {
    fn default() -> Self {
        Inbound {
            id: String::new(),
            name: String::new(),
            protocol: "vless-reality".to_string(),
            port: 0,
            enabled: true,
            sni: String::new(),
            path: String::new(),
            service_name: String::new(),
            host: String::new(),
            outbounds: Vec::new(),
            selected_outbound: String::new(),
            routing_mode: "selector".to_string(),
            cert_fingerprint: String::new(),
            cert_pem: String::new(),
            cert_key_pem: String::new(),
            extra: J::Obj(Vec::new()),
        }
    }
}

impl Inbound {
    pub fn needs_tls(&self) -> bool {
        // shadowtls needs no cert of ours: the handshake fronts a real
        // site (sni) and auth is the per-user password.
        matches!(
            self.protocol.as_str(),
            "vless-ws" | "vless-grpc" | "vless-xhttp" | "vmess-ws" | "trojan"
                | "anytls" | "hysteria2" | "tuic"
        )
    }
    pub fn is_xhttp(&self) -> bool {
        self.protocol == "vless-xhttp"
    }
    pub fn is_shadowtls(&self) -> bool {
        self.protocol == "shadowtls"
    }
    /// Protocols with random-path per-outbound variants (path demux
    /// in the Xray front): WS and XHTTP. Same stored variant_paths.
    pub fn has_path_variants(&self) -> bool {
        self.is_ws() || self.is_xhttp()
    }
    pub fn is_mtproto(&self) -> bool {
        self.protocol == "mtproto"
    }
    pub fn mtproto_secret(&self) -> String {
        self.extra.get_str("mtproto_secret").to_string()
    }
    /// tg:// link; `host` is the public server host (settings.host).
    pub fn tg_link(&self, host: &str) -> String {
        if !self.is_mtproto() {
            return String::new();
        }
        format!(
            "tg://proxy?server={}&port={}&secret={}",
            host,
            self.port,
            self.mtproto_secret()
        )
    }
    pub fn is_ws(&self) -> bool {
        matches!(self.protocol.as_str(), "vless-ws" | "vmess-ws")
    }
    /// Stored random WS path for one outbound variant
    /// (extra.variant_paths[outbound_id]); None until sync generates it.
    pub fn variant_path(&self, outbound_id: &str) -> Option<String> {
        let p = self
            .extra
            .get("variant_paths")
            .map(|v| v.get_str(outbound_id).to_string())
            .unwrap_or_default();
        if valid_variant_path(&p) && p != self.path {
            Some(p)
        } else {
            None
        }
    }
    pub fn to_json(&self) -> J {
        obj(vec![
            ("id", s(&self.id)),
            ("name", s(&self.name)),
            ("protocol", s(&self.protocol)),
            ("port", n(self.port as i64)),
            ("enabled", b(self.enabled)),
            ("sni", s(&self.sni)),
            ("path", s(&self.path)),
            ("service_name", s(&self.service_name)),
            ("host", s(&self.host)),
            ("outbounds", arr(self.outbounds.iter().map(|o| s(o)).collect())),
            ("selected_outbound", s(&self.selected_outbound)),
            ("routing_mode", s(&self.routing_mode)),
            ("cert_fingerprint", s(&self.cert_fingerprint)),
            ("cert_pem", s(&self.cert_pem)),
            ("cert_key_pem", s(&self.cert_key_pem)),
            ("extra", self.extra.clone()),
        ])
    }
    pub fn from_json(j: &J) -> Inbound {
        let d = Inbound::default();
        Inbound {
            id: j.get_str("id").to_string(),
            name: j.get_str("name").to_string(),
            protocol: {
                let p = j.get_str("protocol");
                if p.is_empty() { d.protocol.clone() } else { p.to_string() }
            },
            port: j.get_i64("port").clamp(0, 65535) as u16,
            enabled: j.get("enabled").map(|v| v.as_bool()).unwrap_or(d.enabled),
            sni: j.get_str("sni").to_string(),
            path: j.get_str("path").to_string(),
            service_name: j.get_str("service_name").to_string(),
            host: j.get_str("host").to_string(),
            outbounds: str_list(j, "outbounds"),
            selected_outbound: j.get_str("selected_outbound").to_string(),
            routing_mode: routing_mode_of(j),
            cert_fingerprint: j.get_str("cert_fingerprint").to_string(),
            cert_pem: j.get_str("cert_pem").to_string(),
            cert_key_pem: j.get_str("cert_key_pem").to_string(),
            extra: j.get("extra").cloned().unwrap_or_else(|| J::Obj(Vec::new())),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub name: String,
    pub wg_config: String,
}

impl Default for Profile {
    fn default() -> Self {
        Profile { name: String::new(), wg_config: String::new() }
    }
}

impl Profile {
    pub fn to_json(&self) -> J {
        obj(vec![("name", s(&self.name)), ("wg_config", s(&self.wg_config))])
    }
    pub fn from_json(j: &J) -> Profile {
        Profile {
            name: j.get_str("name").to_string(),
            wg_config: j.get_str("wg_config").to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Outbound {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub uuid: String,
    pub flow: String,
    pub security: String, // xray: reality|tls|none
    pub sni: String,
    pub fingerprint: String, // uTLS fingerprint, e.g. chrome
    pub public_key: String,  // reality public key (xray)
    pub short_id: String,
    pub transport: String, // xray: tcp|ws|grpc
    pub path: String,
    pub service_name: String,
    pub ws_host: String,
    pub region: String, // psiphon egress region etc.
    pub profiles: Vec<Profile>,
    pub wg_config: String,
    pub ovpn_config: String,
    /// Extras, e.g. socks_port override for helper kinds, xray raw config.
    pub extra: J,
}

impl Default for Outbound {
    fn default() -> Self {
        Outbound {
            id: String::new(),
            name: String::new(),
            kind: "direct".to_string(),
            enabled: true,
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            uuid: String::new(),
            flow: String::new(),
            security: String::new(),
            sni: String::new(),
            fingerprint: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            transport: String::new(),
            path: String::new(),
            service_name: String::new(),
            ws_host: String::new(),
            region: String::new(),
            profiles: Vec::new(),
            wg_config: String::new(),
            ovpn_config: String::new(),
            extra: J::Obj(Vec::new()),
        }
    }
}

impl Outbound {
    /// WireGuard profiles, falling back to the single `wg_config` field.
    pub fn wg_profiles(&self) -> Vec<Profile> {
        if !self.profiles.is_empty() {
            self.profiles.clone()
        } else if !self.wg_config.trim().is_empty() {
            vec![Profile { name: "default".to_string(), wg_config: self.wg_config.clone() }]
        } else {
            Vec::new()
        }
    }
    pub fn to_json(&self) -> J {
        obj(vec![
            ("id", s(&self.id)),
            ("name", s(&self.name)),
            ("kind", s(&self.kind)),
            ("enabled", b(self.enabled)),
            ("host", s(&self.host)),
            ("port", n(self.port as i64)),
            ("username", s(&self.username)),
            ("password", s(&self.password)),
            ("uuid", s(&self.uuid)),
            ("flow", s(&self.flow)),
            ("security", s(&self.security)),
            ("sni", s(&self.sni)),
            ("fingerprint", s(&self.fingerprint)),
            ("public_key", s(&self.public_key)),
            ("short_id", s(&self.short_id)),
            ("transport", s(&self.transport)),
            ("path", s(&self.path)),
            ("service_name", s(&self.service_name)),
            ("ws_host", s(&self.ws_host)),
            ("region", s(&self.region)),
            ("profiles", arr(self.profiles.iter().map(|p| p.to_json()).collect())),
            ("wg_config", s(&self.wg_config)),
            ("ovpn_config", s(&self.ovpn_config)),
            ("extra", self.extra.clone()),
        ])
    }
    pub fn from_json(j: &J) -> Outbound {
        let d = Outbound::default();
        Outbound {
            id: j.get_str("id").to_string(),
            name: j.get_str("name").to_string(),
            kind: {
                let k = j.get_str("kind");
                if k.is_empty() { d.kind.clone() } else { k.to_string() }
            },
            enabled: j.get("enabled").map(|v| v.as_bool()).unwrap_or(d.enabled),
            host: j.get_str("host").to_string(),
            port: j.get_i64("port").clamp(0, 65535) as u16,
            username: j.get_str("username").to_string(),
            password: j.get_str("password").to_string(),
            uuid: j.get_str("uuid").to_string(),
            flow: j.get_str("flow").to_string(),
            security: j.get_str("security").to_string(),
            sni: j.get_str("sni").to_string(),
            fingerprint: j.get_str("fingerprint").to_string(),
            public_key: j.get_str("public_key").to_string(),
            short_id: j.get_str("short_id").to_string(),
            transport: j.get_str("transport").to_string(),
            path: j.get_str("path").to_string(),
            service_name: j.get_str("service_name").to_string(),
            ws_host: j.get_str("ws_host").to_string(),
            region: j.get_str("region").to_string(),
            profiles: j.get_arr("profiles").iter().map(Profile::from_json).collect(),
            wg_config: j.get_str("wg_config").to_string(),
            ovpn_config: j.get_str("ovpn_config").to_string(),
            extra: j.get("extra").cloned().unwrap_or_else(|| J::Obj(Vec::new())),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub fingerprint: String,
    pub flow: String,
    pub remark_template: String,
    pub format: String, // base64|plain|singbox|clash
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            host: String::new(),
            port: 0,
            sni: String::new(),
            fingerprint: "chrome".to_string(),
            flow: "xtls-rprx-vision".to_string(),
            remark_template: String::new(),
            format: "base64".to_string(),
        }
    }
}

impl Settings {
    pub fn to_json(&self) -> J {
        obj(vec![
            ("host", s(&self.host)),
            ("port", n(self.port as i64)),
            ("sni", s(&self.sni)),
            ("fingerprint", s(&self.fingerprint)),
            ("flow", s(&self.flow)),
            ("remark_template", s(&self.remark_template)),
            ("format", s(&self.format)),
        ])
    }
    pub fn from_json(j: &J) -> Settings {
        let d = Settings::default();
        let pick = |k: &str, fallback: &str| -> String {
            match j.get(k) {
                Some(v) => v.as_str().to_string(),
                None => fallback.to_string(),
            }
        };
        Settings {
            host: pick("host", &d.host),
            port: j.get_i64("port").clamp(0, 65535) as u16,
            sni: pick("sni", &d.sni),
            fingerprint: pick("fingerprint", &d.fingerprint),
            flow: pick("flow", &d.flow),
            remark_template: pick("remark_template", &d.remark_template),
            format: {
                let f = pick("format", &d.format);
                if f.is_empty() { d.format.clone() } else { f }
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DnsTunnel {
    pub id: String,
    pub name: String,
    pub kind: String, // dnstt|slipstream|vaydns
    pub domain: String,
    pub listen_port: u16,
    pub upstream_port: u16,
    pub enabled: bool,
}

impl Default for DnsTunnel {
    fn default() -> Self {
        DnsTunnel {
            id: String::new(),
            name: String::new(),
            kind: "dnstt".to_string(),
            domain: String::new(),
            listen_port: 53,
            upstream_port: 1080,
            enabled: true,
        }
    }
}

impl DnsTunnel {
    pub fn to_json(&self) -> J {
        obj(vec![
            ("id", s(&self.id)),
            ("name", s(&self.name)),
            ("kind", s(&self.kind)),
            ("domain", s(&self.domain)),
            ("listen_port", n(self.listen_port as i64)),
            ("upstream_port", n(self.upstream_port as i64)),
            ("enabled", b(self.enabled)),
        ])
    }
    pub fn from_json(j: &J) -> DnsTunnel {
        let d = DnsTunnel::default();
        DnsTunnel {
            id: j.get_str("id").to_string(),
            name: j.get_str("name").to_string(),
            kind: {
                let k = j.get_str("kind");
                if k.is_empty() { d.kind.clone() } else { k.to_string() }
            },
            domain: j.get_str("domain").to_string(),
            listen_port: match j.get("listen_port") {
                Some(v) => v.as_i64().clamp(0, 65535) as u16,
                None => d.listen_port,
            },
            upstream_port: j.get_i64("upstream_port").clamp(0, 65535) as u16,
            enabled: j.get("enabled").map(|v| v.as_bool()).unwrap_or(d.enabled),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cloudflared {
    pub enabled: bool,
    pub mode: String, // quick|token
    pub token: String,
    pub hostname: String,
    pub target_port: u16,
}

impl Default for Cloudflared {
    fn default() -> Self {
        Cloudflared {
            enabled: false,
            mode: "quick".to_string(),
            token: String::new(),
            hostname: String::new(),
            target_port: 0,
        }
    }
}

impl Cloudflared {
    pub fn to_json(&self) -> J {
        obj(vec![
            ("enabled", b(self.enabled)),
            ("mode", s(&self.mode)),
            ("token", s(&self.token)),
            ("hostname", s(&self.hostname)),
            ("target_port", n(self.target_port as i64)),
        ])
    }
    pub fn from_json(j: &J) -> Cloudflared {
        let d = Cloudflared::default();
        Cloudflared {
            enabled: j.get_bool("enabled"),
            mode: {
                let m = j.get_str("mode");
                if m.is_empty() { d.mode.clone() } else { m.to_string() }
            },
            token: j.get_str("token").to_string(),
            hostname: j.get_str("hostname").to_string(),
            target_port: j.get_i64("target_port").clamp(0, 65535) as u16,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub version: i64,
    pub users: Vec<User>,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub settings: Settings,
    pub dns_tunnels: Vec<DnsTunnel>,
    pub cloudflared: Cloudflared,
    pub api_token: String,
    pub engine_port: u16,
    /// SSH listen port if known (0 = unknown); inbound ports must not
    /// collide with it. Also read from ACH_SSH_PORT / SSH_PORT /
    /// SSH_CONNECTION at validate time.
    pub ssh_port: u16,
    pub public_host: String,
    pub sandbox: bool,
}

impl Default for State {
    fn default() -> Self {
        State::default_state()
    }
}

/// Resolved routing for one (user, inbound) pair or one entity:
/// enabled attached members + selector default + mode. `owner`
/// (`user-<id>` / `inbound-<id>` / `default`) names the sing-box
/// selector/urltest outbound tag (`route-<owner>`); it is an
/// internal tag, never a user-visible group name.
#[derive(Clone, Debug)]
pub struct Routing<'a> {
    pub owner: String,
    pub members: Vec<&'a Outbound>,
    pub selected: String,
    pub mode: String,
}

impl Routing<'_> {
    /// Selected member if still enabled/attached, else first member.
    pub fn selected_outbound(&self) -> Option<&Outbound> {
        self.members
            .iter()
            .find(|o| o.id == self.selected)
            .copied()
            .or_else(|| self.members.first().copied())
    }
}

impl State {
    pub fn default_state() -> State {
        State {
            version: 2,
            users: Vec::new(),
            inbounds: Vec::new(),
            outbounds: vec![Outbound {
                id: "direct".to_string(),
                name: "Direct".to_string(),
                kind: "direct".to_string(),
                enabled: true,
                ..Outbound::default()
            }],
            settings: Settings::default(),
            dns_tunnels: Vec::new(),
            cloudflared: Cloudflared::default(),
            api_token: String::new(),
            engine_port: 0,
            ssh_port: 0,
            public_host: String::new(),
            sandbox: false,
        }
    }

    pub fn load() -> State {
        crate::state::load()
    }

    pub fn save(&self) -> Result<(), String> {
        crate::state::save(self)
    }

    pub fn to_json(&self) -> J {
        obj(vec![
            ("version", n(self.version)),
            ("users", arr(self.users.iter().map(|u| u.to_json()).collect())),
            ("inbounds", arr(self.inbounds.iter().map(|i| i.to_json()).collect())),
            ("outbounds", arr(self.outbounds.iter().map(|o| o.to_json()).collect())),
            ("settings", self.settings.to_json()),
            ("dns_tunnels", arr(self.dns_tunnels.iter().map(|d| d.to_json()).collect())),
            ("cloudflared", self.cloudflared.to_json()),
            ("api_token", s(&self.api_token)),
            ("engine_port", n(self.engine_port as i64)),
            ("ssh_port", n(self.ssh_port as i64)),
            ("public_host", s(&self.public_host)),
            ("sandbox", b(self.sandbox)),
        ])
    }

    pub fn from_json(j: &J) -> State {
        let d = State::default_state();
        let has = |k: &str| j.get(k).is_some();
        let mut state = State {
            version: if has("version") { j.get_i64("version") } else { d.version },
            users: j.get_arr("users").iter().map(User::from_json).collect(),
            inbounds: j.get_arr("inbounds").iter().map(Inbound::from_json).collect(),
            outbounds: if has("outbounds") {
                j.get_arr("outbounds").iter().map(Outbound::from_json).collect()
            } else {
                d.outbounds.clone()
            },
            settings: j
                .get("settings")
                .map(Settings::from_json)
                .unwrap_or_else(Settings::default),
            dns_tunnels: j.get_arr("dns_tunnels").iter().map(DnsTunnel::from_json).collect(),
            cloudflared: j
                .get("cloudflared")
                .map(Cloudflared::from_json)
                .unwrap_or_default(),
            api_token: j.get_str("api_token").to_string(),
            engine_port: j.get_i64("engine_port").clamp(0, 65535) as u16,
            ssh_port: j.get_i64("ssh_port").clamp(0, 65535) as u16,
            public_host: j.get_str("public_host").to_string(),
            sandbox: j.get_bool("sandbox"),
        };
        state.migrate_legacy_groups(j);
        state.heal_routing();
        state
    }

    /// Migrate a pre-0.2.4 state document (`groups[]` +
    /// `user.outbound_group` / `inbound.outbound_group`, e.g. a
    /// panel-created `panel-user-x` group) to direct attachment:
    /// each referencing user/inbound gets the group's members as its
    /// `outbounds`, its `selected` as `selected_outbound` and its
    /// strategy as `routing_mode` (selector|urltest|fallback).
    /// The old default group (id/name "default", else first group)
    /// is copied onto every inbound without its own attachment, so
    /// users relying on it keep exactly the same routing (a user's
    /// own attachment still wins over the inbound's). Unreferenced
    /// non-default groups defined no routing and are dropped.
    /// Entities that already carry `outbounds` are left alone.
    /// UUIDs are never touched.
    fn migrate_legacy_groups(&mut self, j: &J) {
        // (id, name, strategy, members, selected)
        let groups: Vec<(String, String, String, Vec<String>, String)> = j
            .get_arr("groups")
            .iter()
            .map(|g| {
                (
                    g.get_str("id").to_string(),
                    g.get_str("name").to_string(),
                    {
                        let s = g.get_str("strategy");
                        if s.is_empty() { "selector".to_string() } else { s.to_string() }
                    },
                    str_list(g, "members"),
                    g.get_str("selected").to_string(),
                )
            })
            .collect();
        let user_refs: Vec<String> = j
            .get_arr("users")
            .iter()
            .map(|u| u.get_str("outbound_group").to_string())
            .collect();
        let inbound_refs: Vec<String> = j
            .get_arr("inbounds")
            .iter()
            .map(|i| i.get_str("outbound_group").to_string())
            .collect();
        if groups.is_empty()
            && user_refs.iter().all(|r| r.is_empty())
            && inbound_refs.iter().all(|r| r.is_empty())
        {
            return;
        }
        let find = |key: &str| {
            if key.is_empty() {
                return None;
            }
            groups
                .iter()
                .find(|g| g.0 == key || g.1 == key)
                .or_else(|| groups.iter().find(|g| g.1.eq_ignore_ascii_case(key)))
        };
        for (u, r) in self.users.iter_mut().zip(user_refs.iter()) {
            if u.outbounds.is_empty() {
                if let Some(g) = find(r) {
                    u.outbounds = g.3.clone();
                    u.selected_outbound = g.4.clone();
                    u.routing_mode = g.2.clone();
                }
            }
        }
        for (i, r) in self.inbounds.iter_mut().zip(inbound_refs.iter()) {
            if i.outbounds.is_empty() {
                if let Some(g) = find(r) {
                    i.outbounds = g.3.clone();
                    i.selected_outbound = g.4.clone();
                    i.routing_mode = g.2.clone();
                }
            }
        }
        // Default group -> inbounds still without an attachment.
        let default_group = find("default").or_else(|| groups.first());
        if let Some(g) = default_group {
            if self.inbounds.is_empty() {
                for u in self.users.iter_mut() {
                    if u.outbounds.is_empty() {
                        u.outbounds = g.3.clone();
                        u.selected_outbound = g.4.clone();
                        u.routing_mode = g.2.clone();
                    }
                }
            } else {
                for i in self.inbounds.iter_mut() {
                    if i.outbounds.is_empty() {
                        i.outbounds = g.3.clone();
                        i.selected_outbound = g.4.clone();
                        i.routing_mode = g.2.clone();
                    }
                }
            }
        }
        if self.version < 2 {
            self.version = 2;
        }
    }

    /// Normalize attachments written by older/buggy clients: member
    /// names become ids, unknown/duplicate entries are dropped, an
    /// invalid `selected_outbound` resets to the first attached
    /// outbound, an invalid `routing_mode` resets to `selector`.
    /// Runs on every load (from_json) so a hand-edited state cannot
    /// wedge every mutation/sync in validation.
    pub fn heal_routing(&mut self) {
        let resolve = |state: &State, list: &mut Vec<String>, selected: &mut String, mode: &mut String| {
            let mut out: Vec<String> = Vec::new();
            for m in list.iter() {
                if let Some(o) = state.find_outbound(m) {
                    if !out.contains(&o.id) {
                        out.push(o.id.clone());
                    }
                }
            }
            *list = out;
            if let Some(o) = state.find_outbound(selected) {
                *selected = o.id.clone();
            }
            if !list.contains(selected) {
                *selected = list.first().cloned().unwrap_or_default();
            }
            if !ROUTING_MODES.contains(&mode.as_str()) {
                *mode = "selector".to_string();
            }
        };
        // Borrow split: collect entity routing, heal against &self.
        let mut users: Vec<(Vec<String>, String, String)> = self
            .users
            .iter()
            .map(|u| (u.outbounds.clone(), u.selected_outbound.clone(), u.routing_mode.clone()))
            .collect();
        for (list, selected, mode) in users.iter_mut() {
            resolve(self, list, selected, mode);
        }
        for (u, (list, selected, mode)) in self.users.iter_mut().zip(users) {
            u.outbounds = list;
            u.selected_outbound = selected;
            u.routing_mode = mode;
        }
        let mut inbounds: Vec<(Vec<String>, String, String)> = self
            .inbounds
            .iter()
            .map(|i| (i.outbounds.clone(), i.selected_outbound.clone(), i.routing_mode.clone()))
            .collect();
        for (list, selected, mode) in inbounds.iter_mut() {
            resolve(self, list, selected, mode);
        }
        for (i, (list, selected, mode)) in self.inbounds.iter_mut().zip(inbounds) {
            i.outbounds = list;
            i.selected_outbound = selected;
            i.routing_mode = mode;
        }
    }

    pub fn find_user(&self, key: &str) -> Option<&User> {
        self.users.iter().find(|u| u.id == key || u.name == key).or_else(|| {
            self.users
                .iter()
                .find(|u| u.name.eq_ignore_ascii_case(key))
        })
    }
    pub fn find_inbound(&self, key: &str) -> Option<&Inbound> {
        self.inbounds
            .iter()
            .find(|i| i.id == key || i.name == key)
            .or_else(|| self.inbounds.iter().find(|i| i.name.eq_ignore_ascii_case(key)))
    }
    pub fn find_outbound(&self, key: &str) -> Option<&Outbound> {
        self.outbounds
            .iter()
            .find(|o| o.id == key || o.name == key)
            .or_else(|| self.outbounds.iter().find(|o| o.name.eq_ignore_ascii_case(key)))
    }
    /// Enabled attached outbounds of one entity, resolved and
    /// de-duplicated in attachment order. Disabled/missing entries
    /// are excluded, so a variant for them is never generated.
    pub fn attached_outbounds<'a>(&'a self, attached: &[String]) -> Vec<&'a Outbound> {
        let mut out: Vec<&Outbound> = Vec::new();
        for m in attached {
            if let Some(o) = self.find_outbound(m) {
                if o.enabled && !out.iter().any(|x| x.id == o.id) {
                    out.push(o);
                }
            }
        }
        out
    }

    /// Effective routing for a (user, inbound) pair: the user's
    /// attachment wins, then the inbound's, then `direct`. An
    /// attachment whose outbounds are all disabled yields an empty
    /// member list (fail-closed), never a fall-through.
    pub fn effective_routing<'a>(&'a self, user: &User, inbound: &Inbound) -> Routing<'a> {
        if !user.outbounds.is_empty() {
            return Routing {
                owner: format!("user-{}", user.id),
                members: self.attached_outbounds(&user.outbounds),
                selected: user.selected_outbound.clone(),
                mode: user.routing_mode.clone(),
            };
        }
        if !inbound.outbounds.is_empty() {
            return Routing {
                owner: format!("inbound-{}", inbound.id),
                members: self.attached_outbounds(&inbound.outbounds),
                selected: inbound.selected_outbound.clone(),
                mode: inbound.routing_mode.clone(),
            };
        }
        Routing {
            owner: "default".to_string(),
            members: self.attached_outbounds(&["direct".to_string()]),
            selected: "direct".to_string(),
            mode: "selector".to_string(),
        }
    }

    /// Self-heal Reality SNI and MTProto domain/secret in place.
    /// Reality: empty/IP/localhost/own-hostname SNI becomes
    /// DEFAULT_FRONT_SNI. MTProto: empty/IP/localhost domain becomes the
    /// default; the fake-TLS secret is generated once and kept stable —
    /// only its domain suffix is rewritten if the domain changed, keeping
    /// the random part (explicit regenerate clears it first, see api.rs).
    pub fn heal_inbounds(&mut self) {
        let banned = [self.settings.host.clone(), self.public_host.clone()];
        for i in &mut self.inbounds {
            match i.protocol.as_str() {
                "vless-reality" => {
                    let mut b: Vec<&str> = banned.iter().map(|s| s.as_str()).collect();
                    b.push(&i.host);
                    if !valid_front_domain(&i.sni, &b) {
                        i.sni = DEFAULT_FRONT_SNI.to_string();
                    }
                }
                "shadowtls" => {
                    // Handshake front domain: a real site, never ours.
                    let mut b: Vec<&str> = banned.iter().map(|s| s.as_str()).collect();
                    b.push(&i.host);
                    if !valid_front_domain(&i.sni, &b) {
                        i.sni = DEFAULT_FRONT_SNI.to_string();
                    }
                }
                "mtproto" => {
                    if !valid_front_domain(&i.sni, &[]) {
                        i.sni = DEFAULT_FRONT_SNI.to_string();
                    }
                    let secret = i.mtproto_secret();
                    let want = mtproto_secret_for(
                        &i.sni,
                        mtproto_secret_rand(&secret).unwrap_or(""),
                    );
                    if secret != want {
                        let rand = mtproto_secret_rand(&secret)
                            .map(|r| r.to_string())
                            .unwrap_or_else(|| util::rand_hex(16));
                        let fixed = mtproto_secret_for(&i.sni, &rand);
                        i.extra.set("mtproto_secret", s(&fixed));
                    }
                }
                _ => {}
            }
        }
    }

    /// Generate/prune stored random WS/XHTTP variant paths
    /// (extra.variant_paths[outbound_id] = "/<random>"). One stable path
    /// per (WS inbound, outbound) for every outbound attached to any
    /// user or inbound (plus `direct`, the implicit default); generated
    /// once, kept across syncs, pruned when the outbound is detached
    /// everywhere or deleted (re-attaching regenerates). Called from
    /// singbox::prepare (sync) only, so paths are persisted before any
    /// sub link can carry them.
    pub fn heal_variant_paths(&mut self) {
        let mut desired: Vec<String> = Vec::new();
        let attached: Vec<&String> = self
            .users
            .iter()
            .flat_map(|u| u.outbounds.iter())
            .chain(self.inbounds.iter().flat_map(|i| i.outbounds.iter()))
            .collect();
        for m in attached {
            if let Some(o) = self.find_outbound(m) {
                if !desired.contains(&o.id) {
                    desired.push(o.id.clone());
                }
            }
        }
        if let Some(o) = self.find_outbound("direct") {
            if !desired.contains(&o.id) {
                desired.push(o.id.clone());
            }
        }
        for i in &mut self.inbounds {
            if !i.has_path_variants() {
                if i.extra.get("variant_paths").is_some() {
                    i.extra.set("variant_paths", J::Obj(Vec::new()));
                }
                continue;
            }
            let base = if i.path.is_empty() { "/".to_string() } else { i.path.clone() };
            let existing = i.extra.get("variant_paths").cloned().unwrap_or(J::Obj(Vec::new()));
            let mut pairs: Vec<(String, J)> = Vec::new();
            let mut used: Vec<String> = vec![base];
            for oid in &desired {
                let cur = existing.get_str(oid).to_string();
                let path = if valid_variant_path(&cur) && !used.contains(&cur) {
                    cur
                } else {
                    loop {
                        let cand = format!("/{}", util::rand_hex(8));
                        if !used.contains(&cand) {
                            break cand;
                        }
                    }
                };
                used.push(path.clone());
                pairs.push((oid.clone(), s(&path)));
            }
            i.extra.set("variant_paths", J::Obj(pairs));
        }
    }

    /// Ports owned outside the inbound list that inbounds/DNS tunnels
    /// must not collide with: panel API (state engine_port, ACH_PORT env,
    /// etc/install.env), SSH (state ssh_port, ACH_SSH_PORT / SSH_PORT env,
    /// SSH_CONNECTION's server port). Each entry is (port, owner label).
    pub fn known_reserved_ports(&self) -> Vec<(u16, String)> {
        let mut out: Vec<(u16, String)> = Vec::new();
        let push = |port: i64, label: &str, out: &mut Vec<(u16, String)>| {
            if (1..=65535).contains(&port) && !out.iter().any(|(p, _)| *p == port as u16) {
                out.push((port as u16, label.to_string()));
            }
        };
        push(self.engine_port as i64, "panel API port", &mut out);
        push(self.ssh_port as i64, "SSH port", &mut out);
        if let Ok(v) = std::env::var("ACH_PORT") {
            push(v.trim().parse().unwrap_or(0), "panel API port (ACH_PORT)", &mut out);
        }
        for key in ["ACH_SSH_PORT", "SSH_PORT"] {
            if let Ok(v) = std::env::var(key) {
                push(v.trim().parse().unwrap_or(0), "SSH port", &mut out);
            }
        }
        if let Ok(v) = std::env::var("SSH_CONNECTION") {
            // "client_ip client_port server_ip server_port"
            if let Some(p) = v.split_whitespace().nth(3) {
                push(p.parse().unwrap_or(0), "SSH port", &mut out);
            }
        }
        // install.sh persists ACH_PORT (and ACH_SSH_PORT if set) here;
        // the panel runs the CLI over SSH without those env vars.
        let env_file = util::home_dir().join("etc").join("install.env");
        if let Ok(text) = std::fs::read_to_string(&env_file) {
            for line in text.lines() {
                let line = line.trim().trim_start_matches("export ").trim();
                if let Some((k, v)) = line.split_once('=') {
                    let v = v.trim().trim_matches(|c| c == '\'' || c == '"');
                    match k.trim() {
                        "ACH_PORT" => {
                            push(v.parse().unwrap_or(0), "panel API port", &mut out)
                        }
                        "ACH_SSH_PORT" => push(v.parse().unwrap_or(0), "SSH port", &mut out),
                        _ => {}
                    }
                }
            }
        }
        out
    }

    fn check_attachment(
        &self,
        what: &str,
        name: &str,
        attached: &[String],
        selected: &str,
        mode: &str,
    ) -> Result<(), String> {
        if !ROUTING_MODES.contains(&mode) {
            return Err(format!(
                "{} '{}' has invalid routing_mode '{}' (selector|urltest|fallback)",
                what, name, mode
            ));
        }
        for m in attached {
            if self.find_outbound(m).is_none() {
                return Err(format!(
                    "{} '{}' attached outbound '{}' does not exist",
                    what, name, m
                ));
            }
        }
        if !selected.is_empty()
            && !attached.iter().any(|m| {
                m == selected
                    || self
                        .find_outbound(m)
                        .map(|o| o.name == selected)
                        .unwrap_or(false)
            })
        {
            return Err(format!(
                "{} '{}' selected_outbound '{}' is not attached",
                what, name, selected
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_reserved(&self.known_reserved_ports())
    }

    /// validate() with an explicit reserved-port list (tests pass their
    /// own so env/install.env of the test host cannot leak in).
    pub fn validate_with_reserved(&self, reserved_ports: &[(u16, String)]) -> Result<(), String> {
        fn check_collection(
            label: &str,
            items: Vec<(&str, &str)>, // (id, name)
        ) -> Result<(), String> {
            let mut ids: Vec<&str> = Vec::new();
            let mut names: Vec<String> = Vec::new();
            for (id, name) in items {
                if id.trim().is_empty() {
                    return Err(format!("{} with empty id (name '{}')", label, name));
                }
                if !util::valid_name(name) {
                    return Err(format!("{} '{}' has an invalid name", label, id));
                }
                if ids.contains(&id) {
                    return Err(format!("duplicate {} id '{}'", label, id));
                }
                let lower = name.to_lowercase();
                if names.contains(&lower) {
                    return Err(format!("duplicate {} name '{}'", label, name));
                }
                ids.push(id);
                names.push(lower);
            }
            Ok(())
        }

        check_collection(
            "user",
            self.users.iter().map(|u| (u.id.as_str(), u.name.as_str())).collect(),
        )?;
        check_collection(
            "inbound",
            self.inbounds.iter().map(|i| (i.id.as_str(), i.name.as_str())).collect(),
        )?;
        check_collection(
            "outbound",
            self.outbounds.iter().map(|o| (o.id.as_str(), o.name.as_str())).collect(),
        )?;
        check_collection(
            "dns tunnel",
            self.dns_tunnels.iter().map(|d| (d.id.as_str(), d.name.as_str())).collect(),
        )?;

        // Users: uuid present and unique; attachment resolves.
        let mut uuids: Vec<&str> = Vec::new();
        for u in &self.users {
            if u.uuid.trim().is_empty() {
                return Err(format!("user '{}' has no uuid", u.name));
            }
            if uuids.contains(&u.uuid.as_str()) {
                return Err(format!("duplicate user uuid (user '{}')", u.name));
            }
            uuids.push(&u.uuid);
            self.check_attachment("user", &u.name, &u.outbounds, &u.selected_outbound, &u.routing_mode)?;
        }

        // Ports: every inbound (any protocol, enabled or not — one
        // allocated port, one owner, TCP or UDP) and every DNS tunnel
        // must own a unique port, clear of reserved helper ports, the
        // panel API port and the SSH port when known. Checked on every
        // create/edit/enable (api finish) and on sync, before anything
        // is started, so a collision is a named error, never a sidecar
        // silently failing to bind (the MTProto-on-Reality-port bug).
        let reserved = |port: u16| -> Option<&'static str> {
            match port {
                22 => Some("ssh"),
                9050..=9149 => Some("tor socks range"),
                18081..=18180 => Some("psiphon socks range"),
                19090 => Some("clash api"),
                19094 => Some("xray stats api"),
                19100..=19399 => Some("helper socks range"),
                _ => None,
            }
        };
        let check_port = |owner: &str, port: u16, ports: &[(u16, String)]| -> Result<(), String> {
            if let Some(what) = reserved(port) {
                return Err(format!(
                    "port conflict: {} port {} collides with reserved {} port",
                    owner, port, what
                ));
            }
            if let Some((_, label)) = reserved_ports.iter().find(|(p, _)| *p == port) {
                return Err(format!(
                    "port conflict: {} port {} collides with {} {}",
                    owner, port, label, port
                ));
            }
            if let Some((_, other)) = ports.iter().find(|(p, _)| *p == port) {
                return Err(format!(
                    "port conflict: {} port {} collides with {}",
                    owner, port, other
                ));
            }
            Ok(())
        };
        let mut ports: Vec<(u16, String)> = Vec::new();
        for i in &self.inbounds {
            if !PROTOCOLS.contains(&i.protocol.as_str()) {
                return Err(format!("inbound '{}' has unknown protocol '{}'", i.name, i.protocol));
            }
            if i.port == 0 {
                return Err(format!("inbound '{}' has no port", i.name));
            }
            let owner = format!("inbound '{}' ({})", i.name, i.protocol);
            check_port(&owner, i.port, &ports)?;
            ports.push((i.port, owner));
            self.check_attachment("inbound", &i.name, &i.outbounds, &i.selected_outbound, &i.routing_mode)?;
        }
        for d in &self.dns_tunnels {
            if !DNS_KINDS.contains(&d.kind.as_str()) {
                return Err(format!("dns tunnel '{}' has unknown kind '{}'", d.name, d.kind));
            }
            if d.listen_port == 0 {
                return Err(format!("dns tunnel '{}' has no listen port", d.name));
            }
            let owner = format!("dns tunnel '{}' ({})", d.name, d.kind);
            check_port(&owner, d.listen_port, &ports)?;
            ports.push((d.listen_port, owner));
        }

        for o in &self.outbounds {
            if !OUTBOUND_KINDS.contains(&o.kind.as_str()) {
                return Err(format!("outbound '{}' has unknown kind '{}'", o.name, o.kind));
            }
        }

        if !matches!(
            self.settings.format.as_str(),
            "base64" | "plain" | "singbox" | "clash"
        ) {
            return Err(format!("invalid sub format '{}'", self.settings.format));
        }
        if !matches!(self.cloudflared.mode.as_str(), "quick" | "token") {
            return Err(format!("invalid cloudflared mode '{}'", self.cloudflared.mode));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound(id: &str, port: u16) -> Inbound {
        Inbound {
            id: id.to_string(),
            name: id.to_string(),
            protocol: "vless-ws".to_string(),
            port,
            ..Inbound::default()
        }
    }

    #[test]
    fn default_state_validates_and_roundtrips() {
        let st = State::default_state();
        st.validate().unwrap();
        assert_eq!(st.outbounds[0].kind, "direct");
        assert_eq!(st.version, 2);
        let back = State::from_json(&J::parse(&st.to_json().stringify()).unwrap());
        assert_eq!(st, back);
    }

    #[test]
    fn validate_port_conflict_and_reserved() {
        let mut st = State::default_state();
        st.inbounds = vec![inbound("a", 8443), inbound("b", 8443)];
        let err = st.validate().unwrap_err();
        assert!(err.contains("8443"), "{}", err);

        st.inbounds = vec![inbound("a", 19090)];
        assert!(st.validate().unwrap_err().contains("clash"));

        st.inbounds = vec![inbound("a", 8443)];
        st.engine_port = 8443;
        let err = st
            .validate_with_reserved(&[(8443, "panel API port".to_string())])
            .unwrap_err();
        assert!(err.contains("panel API"), "{}", err);

        // MTProto colliding with a WS inbound, panel API and SSH ports.
        let mut mt = inbound("tg", 25571);
        mt.protocol = "mtproto".to_string();
        st.engine_port = 0;
        st.inbounds = vec![inbound("ws", 25571), mt];
        let err = st.validate_with_reserved(&[]).unwrap_err();
        assert!(err.contains("port conflict") && err.contains("25571"), "{}", err);
        assert!(err.contains("mtproto") && err.contains("ws"), "{}", err);

        st.inbounds = vec![inbound("ws", 2053)];
        let err = st
            .validate_with_reserved(&[(2053, "panel API port".to_string())])
            .unwrap_err();
        assert!(err.contains("panel API port 2053"), "{}", err);

        st.inbounds = vec![inbound("ws", 25291)];
        let err = st
            .validate_with_reserved(&[(25291, "SSH port".to_string())])
            .unwrap_err();
        assert!(err.contains("SSH port 25291"), "{}", err);

        st.engine_port = 0;
        st.inbounds = vec![inbound("a", 8443)];
        st.inbounds[0].outbounds = vec!["missing".to_string()];
        assert!(st.validate().unwrap_err().contains("does not exist"));

        st.inbounds[0].outbounds = vec!["direct".to_string()];
        st.inbounds[0].routing_mode = "bogus".to_string();
        assert!(st.validate().unwrap_err().contains("routing_mode"));

        st.inbounds[0].routing_mode = "selector".to_string();
        st.inbounds[0].selected_outbound = "other".to_string();
        assert!(st.validate().unwrap_err().contains("not attached"));
    }


    #[test]
    fn legacy_group_state_migrates_to_attachment() {
        // Old shape: groups[] + outbound_group refs (panel-user-x),
        // default group relied on by the inbound-less path.
        let doc = J::parse(
            r#"{
              "version": 1,
              "users": [
                {"id":"x","name":"x","uuid":"11111111-2222-4333-8444-555555555555",
                 "sub_token":"tok","outbound_group":"panel-user-x"},
                {"id":"y","name":"y","uuid":"22222222-2222-4333-8444-555555555555",
                 "sub_token":"tok2","outbound_group":""}
              ],
              "inbounds": [
                {"id":"ws","name":"WS","protocol":"vless-ws","port":25571,
                 "path":"/ws","outbound_group":""},
                {"id":"re","name":"RE","protocol":"vless-reality","port":25590,
                 "sni":"www.microsoft.com","outbound_group":"fast"}
              ],
              "outbounds": [
                {"id":"direct","name":"Direct","kind":"direct","enabled":true},
                {"id":"socks1","name":"Socks","kind":"socks","enabled":true,
                 "host":"127.0.0.1","port":1080}
              ],
              "groups": [
                {"id":"default","name":"Default","strategy":"selector",
                 "members":["direct"],"selected":"direct"},
                {"id":"panel-user-x","name":"panel-user-x","strategy":"urltest",
                 "members":["direct","socks1"],"selected":"socks1"},
                {"id":"fast","name":"Fast","strategy":"fallback",
                 "members":["socks1","direct"],"selected":"direct"},
                {"id":"unused","name":"Unused","strategy":"selector",
                 "members":["direct"],"selected":"direct"}
              ]
            }"#,
        )
        .unwrap();
        let st = State::from_json(&doc);
        // User attachment from its panel group; UUID untouched.
        assert_eq!(st.users[0].outbounds, vec!["direct", "socks1"]);
        assert_eq!(st.users[0].selected_outbound, "socks1");
        assert_eq!(st.users[0].routing_mode, "urltest");
        assert_eq!(st.users[0].uuid, "11111111-2222-4333-8444-555555555555");
        // User without a group inherits (empty attachment).
        assert!(st.users[1].outbounds.is_empty());
        // Inbound with a group gets it; inbound without gets default.
        assert_eq!(st.inbounds[1].outbounds, vec!["socks1", "direct"]);
        assert_eq!(st.inbounds[1].routing_mode, "fallback");
        assert_eq!(st.inbounds[0].outbounds, vec!["direct"]);
        assert_eq!(st.inbounds[0].selected_outbound, "direct");
        assert_eq!(st.version, 2);
        st.validate().unwrap();
        // Serialized form has no group concept left.
        let text = st.to_json().stringify();
        assert!(!text.contains("groups"), "{}", text);
        assert!(!text.contains("outbound_group"), "{}", text);
        assert!(!text.contains("panel-user-x"), "{}", text);
        // Effective routing: user wins over inbound; y inherits inbound.
        let r = st.effective_routing(&st.users[0], &st.inbounds[0]);
        assert_eq!(r.members.len(), 2);
        assert_eq!(r.selected_outbound().unwrap().id, "socks1");
        let r = st.effective_routing(&st.users[1], &st.inbounds[1]);
        assert_eq!(r.mode, "fallback");
        // Roundtrip is stable (no re-migration drift).
        let back = State::from_json(&J::parse(&text).unwrap());
        assert_eq!(st, back);
    }

    #[test]
    fn emoji_name_roundtrip() {
        let mut st = State::default_state();
        st.users.push(User {
            id: "u1".to_string(),
            name: "🔥 Mahdi".to_string(),
            uuid: util::uuid4(),
            sub_token: "tok".to_string(),
            ..User::default()
        });
        st.validate().unwrap();
        let back = State::from_json(&J::parse(&st.to_json().pretty()).unwrap());
        assert_eq!(back.users[0].name, "🔥 Mahdi");
        assert!(back.find_user("🔥 Mahdi").is_some());
    }
}
