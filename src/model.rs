//! Plain data model + JSON (de)serialization + validation.
//!
//! Conventions:
//! - `port` fields are `u16` (0 = unset where that makes sense).
//! - `outbound_group` / group `members` / `selected` store ids; lookup
//!   helpers also accept names so CLI input can use either.
//! - `Settings.port` is a stored default for new inbounds / panel use; link
//!   generation always uses each inbound's own port.
//! - `State.sandbox` flags sandbox/no-root deployments (informational).

use crate::json::{arr, b, n, obj, s, J};
use crate::util;

pub const PROTOCOLS: &[&str] = &[
    "vless-reality",
    "vless-ws",
    "vless-grpc",
    "vmess-ws",
    "vmess-tcp",
    "trojan",
    "shadowsocks",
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

#[derive(Clone, Debug, PartialEq)]
pub struct User {
    pub id: String,
    pub name: String,
    pub uuid: String,
    pub enabled: bool,
    pub expiry_unix: i64,        // 0 = never
    pub traffic_limit_bytes: i64, // 0 = unlimited
    pub used_bytes: i64,
    pub sub_enabled: bool,
    pub sub_token: String,
    pub outbound_group: String, // "" = inherit inbound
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
            sub_enabled: true,
            sub_token: String::new(),
            outbound_group: String::new(),
            created: 0,
        }
    }
}

impl User {
    pub fn expired(&self) -> bool {
        self.expiry_unix > 0 && self.expiry_unix <= util::now_unix()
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
            ("sub_enabled", b(self.sub_enabled)),
            ("sub_token", s(&self.sub_token)),
            ("outbound_group", s(&self.outbound_group)),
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
            expiry_unix: j.get_i64("expiry_unix"),
            traffic_limit_bytes: j.get_i64("traffic_limit_bytes"),
            used_bytes: j.get_i64("used_bytes"),
            sub_enabled: j
                .get("sub_enabled")
                .map(|v| v.as_bool())
                .unwrap_or(d.sub_enabled),
            sub_token: j.get_str("sub_token").to_string(),
            outbound_group: j.get_str("outbound_group").to_string(),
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
    pub outbound_group: String,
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
            outbound_group: String::new(),
            cert_fingerprint: String::new(),
            cert_pem: String::new(),
            cert_key_pem: String::new(),
            extra: J::Obj(Vec::new()),
        }
    }
}

impl Inbound {
    pub fn needs_tls(&self) -> bool {
        matches!(
            self.protocol.as_str(),
            "vless-ws" | "vless-grpc" | "vmess-ws" | "trojan" | "anytls" | "hysteria2" | "tuic"
        )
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
            ("outbound_group", s(&self.outbound_group)),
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
            outbound_group: j.get_str("outbound_group").to_string(),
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
pub struct Group {
    pub id: String,
    pub name: String,
    pub strategy: String, // urltest|selector|fallback
    pub members: Vec<String>,
    pub selected: String,
}

impl Default for Group {
    fn default() -> Self {
        Group {
            id: String::new(),
            name: String::new(),
            strategy: "selector".to_string(),
            members: Vec::new(),
            selected: String::new(),
        }
    }
}

impl Group {
    pub fn to_json(&self) -> J {
        obj(vec![
            ("id", s(&self.id)),
            ("name", s(&self.name)),
            ("strategy", s(&self.strategy)),
            ("members", arr(self.members.iter().map(|m| s(m)).collect())),
            ("selected", s(&self.selected)),
        ])
    }
    pub fn from_json(j: &J) -> Group {
        let d = Group::default();
        Group {
            id: j.get_str("id").to_string(),
            name: j.get_str("name").to_string(),
            strategy: {
                let v = j.get_str("strategy");
                if v.is_empty() { d.strategy.clone() } else { v.to_string() }
            },
            members: j
                .get_arr("members")
                .iter()
                .map(|m| m.as_str().to_string())
                .filter(|m| !m.is_empty())
                .collect(),
            selected: j.get_str("selected").to_string(),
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
    pub groups: Vec<Group>,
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

impl State {
    pub fn default_state() -> State {
        State {
            version: 1,
            users: Vec::new(),
            inbounds: Vec::new(),
            outbounds: vec![Outbound {
                id: "direct".to_string(),
                name: "Direct".to_string(),
                kind: "direct".to_string(),
                enabled: true,
                ..Outbound::default()
            }],
            groups: vec![Group {
                id: "default".to_string(),
                name: "Default".to_string(),
                strategy: "selector".to_string(),
                members: vec!["direct".to_string()],
                selected: "direct".to_string(),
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
            ("groups", arr(self.groups.iter().map(|g| g.to_json()).collect())),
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
        State {
            version: if has("version") { j.get_i64("version") } else { d.version },
            users: j.get_arr("users").iter().map(User::from_json).collect(),
            inbounds: j.get_arr("inbounds").iter().map(Inbound::from_json).collect(),
            outbounds: if has("outbounds") {
                j.get_arr("outbounds").iter().map(Outbound::from_json).collect()
            } else {
                d.outbounds.clone()
            },
            groups: if has("groups") {
                j.get_arr("groups").iter().map(Group::from_json).collect()
            } else {
                d.groups.clone()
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
    pub fn find_group(&self, key: &str) -> Option<&Group> {
        if key.is_empty() {
            return None;
        }
        self.groups
            .iter()
            .find(|g| g.id == key || g.name == key)
            .or_else(|| self.groups.iter().find(|g| g.name.eq_ignore_ascii_case(key)))
    }
    pub fn find_dns_tunnel(&self, key: &str) -> Option<&DnsTunnel> {
        self.dns_tunnels
            .iter()
            .find(|d| d.id == key || d.name == key)
            .or_else(|| self.dns_tunnels.iter().find(|d| d.name.eq_ignore_ascii_case(key)))
    }

    /// The default routing group: id/name "default", else the first group.
    pub fn default_group(&self) -> Option<&Group> {
        self.find_group("default").or_else(|| self.groups.first())
    }

    /// Effective outbound group for a (user, inbound) pair: the user's
    /// attached group wins, then the inbound's, then the default group.
    pub fn effective_group(&self, user: &User, inbound: &Inbound) -> Option<&Group> {
        self.find_group(&user.outbound_group)
            .or_else(|| self.find_group(&inbound.outbound_group))
            .or_else(|| self.default_group())
    }

    /// Enabled member outbounds of a group, resolved and de-duplicated,
    /// in member order. Disabled/missing members are excluded, so a
    /// variant for them is never generated (fail-closed).
    pub fn group_members<'a>(&'a self, group: &Group) -> Vec<&'a Outbound> {
        let mut out: Vec<&Outbound> = Vec::new();
        for m in &group.members {
            if let Some(o) = self.find_outbound(m) {
                if o.enabled && !out.iter().any(|x| x.id == o.id) {
                    out.push(o);
                }
            }
        }
        out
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

    /// Generate/prune stored random WS variant paths
    /// (extra.variant_paths[outbound_id] = "/<random>"). One stable path
    /// per (WS inbound, outbound) for every outbound that is a member of
    /// any group; generated once, kept across syncs, pruned when the
    /// outbound leaves every group or is deleted (re-adding regenerates).
    /// Called from singbox::prepare (sync) only, so paths are persisted
    /// before any sub link can carry them.
    pub fn heal_variant_paths(&mut self) {
        let mut desired: Vec<String> = Vec::new();
        for g in &self.groups {
            for m in &g.members {
                if let Some(o) = self.find_outbound(m) {
                    if !desired.contains(&o.id) {
                        desired.push(o.id.clone());
                    }
                }
            }
        }
        for i in &mut self.inbounds {
            if !i.is_ws() {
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
            "group",
            self.groups.iter().map(|g| (g.id.as_str(), g.name.as_str())).collect(),
        )?;
        check_collection(
            "dns tunnel",
            self.dns_tunnels.iter().map(|d| (d.id.as_str(), d.name.as_str())).collect(),
        )?;

        // Users: uuid present and unique; group reference resolves.
        let mut uuids: Vec<&str> = Vec::new();
        for u in &self.users {
            if u.uuid.trim().is_empty() {
                return Err(format!("user '{}' has no uuid", u.name));
            }
            if uuids.contains(&u.uuid.as_str()) {
                return Err(format!("duplicate user uuid (user '{}')", u.name));
            }
            uuids.push(&u.uuid);
            if !u.outbound_group.is_empty() && self.find_group(&u.outbound_group).is_none() {
                return Err(format!(
                    "user '{}' references unknown outbound group '{}'",
                    u.name, u.outbound_group
                ));
            }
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
                9050 => Some("tor socks"),
                19081 => Some("psiphon socks"),
                19090 => Some("clash api"),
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
            if !i.outbound_group.is_empty() && self.find_group(&i.outbound_group).is_none() {
                return Err(format!(
                    "inbound '{}' references unknown outbound group '{}'",
                    i.name, i.outbound_group
                ));
            }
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

        for g in &self.groups {
            if !matches!(g.strategy.as_str(), "urltest" | "selector" | "fallback") {
                return Err(format!("group '{}' has invalid strategy '{}'", g.name, g.strategy));
            }
            for m in &g.members {
                if self.find_outbound(m).is_none() {
                    return Err(format!("group '{}' member '{}' does not exist", g.name, m));
                }
            }
            if !g.selected.is_empty()
                && !g.members.iter().any(|m| {
                    m == &g.selected
                        || self
                            .find_outbound(m)
                            .map(|o| o.name == g.selected)
                            .unwrap_or(false)
                })
            {
                return Err(format!(
                    "group '{}' selected '{}' is not a member",
                    g.name, g.selected
                ));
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
        assert_eq!(st.groups[0].id, "default");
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
        st.groups[0].members = vec!["missing".to_string()];
        assert!(st.validate().unwrap_err().contains("does not exist"));

        st.groups[0].members = vec!["direct".to_string()];
        st.groups[0].strategy = "bogus".to_string();
        assert!(st.validate().unwrap_err().contains("strategy"));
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
