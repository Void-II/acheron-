//! Std-only HTTP/1.1 API server (SPEC.md: http.rs, Agent B).
//!
//! Routes:
//!   GET  /health                 open; {ok,version,time}
//!   POST /api                    Authorization: Bearer <api_token>
//!                                body {"cmd":"users list","args":{...}}
//!                                cmd may also be ["users","list"] or
//!                                "users.list"; extra top-level fields are
//!                                merged into args. Response is the same
//!                                JSON object the CLI `api` mode prints.
//!   GET  /sub/<token>[?format=]  subscription for sub_token/uuid owner
//!   GET  /                       minimal service info
//!
//! The api_token is generated+stored on first serve if empty and printed
//! on every serve start. No TLS in std Rust: front this with a cloudflared
//! tunnel or a reverse proxy for HTTPS; do not expose the plain port.

use crate::api::{self, ApiErr, VERSION};
use crate::json::{b, n, obj, s, J};
use crate::services;
use crate::state;
use crate::sub;
use crate::util;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

pub const DEFAULT_PORT: i64 = 12080;
const MAX_BODY: usize = 10 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;

/// Blocking server. `port <= 0` means DEFAULT_PORT.
pub fn serve(port: i64) -> Result<J, String> {
    let port = if port > 0 { port } else { DEFAULT_PORT };
    if !(1..=65535).contains(&port) {
        return Err(format!("invalid port: {}", port));
    }
    let mut st = state::load();
    if st.api_token.is_empty() {
        st.api_token = util::rand_hex(24);
        state::save(&st)?;
    }
    let token = st.api_token.clone();
    // Autostart sidecars with the panel: MTProto inbounds and an enabled
    // cloudflared tunnel come back after install/update restarts.
    // Best-effort in a thread; failures land in their service logs/status.
    {
        let st = st.clone();
        std::thread::spawn(move || {
            let _ = services::sync_mtproto(&st);
            let _ = services::sync_wsfront(&st);
            // Attached tor/psiphon/etc. helpers come back with the panel.
            let _ = crate::helpers::sync_helpers(&st);
            if st.cloudflared.enabled && !services::is_running("cloudflared") {
                let _ = services::start_cloudflared(&st);
            }
        });
    }
    // Watchdog + usage/enforcement loop: restart dead sidecars
    // (pidfile desired-state, backoff cap), poll traffic counters,
    // re-sync when a user crosses expiry/limit. ACH_WATCHDOG_SECS
    // tunes the tick (default 5).
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(crate::watchdog::tick_secs()));
        let _ = crate::watchdog::tick();
    });
    // Fast usage poll: clash_api only lists OPEN connections, so
    // the 5s watchdog tick alone misses short flows. Poll every
    // ACH_USAGE_POLL_MS (default 250); enforcement re-sync stays
    // on the watchdog tick. Polls are lock-serialized (usage.rs).
    std::thread::spawn(move || loop {
        std::thread::sleep(crate::usage::poll_interval());
        let mut st = state::load();
        let _ = crate::usage::poll(&mut st);
    });
    let listener = TcpListener::bind(("0.0.0.0", port as u16))
        .map_err(|e| format!("bind 0.0.0.0:{}: {}", port, e))?;
    println!("acheron api listening on http://0.0.0.0:{}", port);
    println!("api_token: {}", token);
    println!("POST /api with Authorization: Bearer <api_token>; \
              GET /sub/<token>; GET /health");
    println!("note: plain HTTP (no TLS in std) — front with cloudflared \
              tunnel / reverse proxy for HTTPS");
    use std::io::stdout;
    let _ = stdout().flush();
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let token = token.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &token);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(obj(vec![("ok", b(true))]))
}

struct Req {
    method: String,
    path: String,   // without query
    query: String,
    headers: Vec<(String, String)>, // lower-cased names
    body: Vec<u8>,
}
impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn query_get(&self, key: &str) -> Option<String> {
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key { return Some(pct_decode(v)); }
            }
        }
        None
    }
}

fn read_req(stream: &mut TcpStream) -> Option<Req> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(p) = find(&buf, b"\r\n\r\n") { break p + 4; }
        if buf.len() > MAX_HEAD { return None; }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(k) => buf.extend_from_slice(&chunk[..k]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let content_len: usize = headers.iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    if content_len > MAX_BODY { return None; }
    let mut body: Vec<u8> = buf[head_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(k) => body.extend_from_slice(&chunk[..k]),
            Err(_) => break,
        }
    }
    body.truncate(content_len);
    Some(Req { method, path, query, headers, body })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, status: u16, ctype: &str, body: &[u8]) {
    respond_extra(stream, status, ctype, body, &[]);
}
fn respond_extra(
    stream: &mut TcpStream,
    status: u16,
    ctype: &str,
    body: &[u8],
    extra_headers: &[(String, String)],
) {
    let reason = match status {
        200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        404 => "Not Found", 405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Connection: close\r\nCache-Control: no-store\r\n",
        status, reason, ctype, body.len());
    for (k, v) in extra_headers {
        // Header values are ours (numbers / user name); strip CRLF.
        let v: String = v.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
fn respond_json(stream: &mut TcpStream, status: u16, j: &J) {
    respond(stream, status, "application/json", j.stringify().as_bytes());
}
fn err_json(code: &str, msg: &str) -> J {
    obj(vec![("ok", b(false)), ("error", s(msg)), ("code", s(code))])
}

fn token_ok(req: &Req, token: &str) -> bool {
    let given = req.header("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(|v| v.trim().to_string())
        .or_else(|| req.header("x-api-token").map(|v| v.trim().to_string()));
    match given {
        Some(g) => ct_eq(g.as_bytes(), token.as_bytes()),
        None => false,
    }
}
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

fn pct_decode(v: &str) -> String {
    let bytes = v.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(n) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn handle(mut stream: TcpStream, token: &str) -> std::io::Result<()> {
    let req = match read_req(&mut stream) {
        Some(r) => r,
        None => {
            respond_json(&mut stream, 400, &err_json("bad_request", "bad request"));
            return Ok(());
        }
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            respond_json(&mut stream, 200, &obj(vec![
                ("ok", b(true)), ("name", s("acheron")),
                ("version", s(VERSION)), ("time", n(util::now_unix())),
            ]));
        }
        ("GET", "/") => {
            respond_json(&mut stream, 200, &obj(vec![
                ("ok", b(true)), ("name", s("acheron")),
                ("version", s(VERSION)),
                ("endpoints", crate::json::arr(vec![
                    s("GET /health"), s("POST /api"), s("GET /sub/<token>"),
                ])),
            ]));
        }
        ("POST", "/api") => handle_api(&mut stream, &req, token),
        ("GET", path) if path.starts_with("/sub/") => {
            handle_sub(&mut stream, &req, &path["/sub/".len()..]);
        }
        (_, "/api") | (_, "/health") => {
            respond_json(&mut stream, 405,
                &err_json("method_not_allowed", "method not allowed"));
        }
        _ => {
            respond_json(&mut stream, 404, &err_json("not_found", "not found"));
        }
    }
    Ok(())
}

fn handle_api(stream: &mut TcpStream, req: &Req, token: &str) {
    if !token_ok(req, token) {
        respond_json(stream, 401,
            &err_json("unauthorized", "missing or wrong Bearer api_token"));
        return;
    }
    let text = String::from_utf8_lossy(&req.body).to_string();
    let body = match J::parse(if text.trim().is_empty() { "{}" } else { &text }) {
        Ok(j @ J::Obj(_)) => j,
        Ok(_) => {
            respond_json(stream, 400,
                &err_json("invalid", "body must be a JSON object"));
            return;
        }
        Err(e) => {
            respond_json(stream, 400, &err_json("invalid", &e));
            return;
        }
    };
    // cmd: "users list" | "users.list" | ["users","list"]; also "command".
    let words: Vec<String> = match body.get("cmd").or_else(|| body.get("command")) {
        Some(J::Str(c)) => c.replace('.', " ").split_whitespace()
            .map(|w| w.to_string()).collect(),
        Some(J::Arr(items)) => items.iter()
            .map(|v| v.as_str().to_string()).collect(),
        _ => Vec::new(),
    };
    if words.is_empty() {
        respond_json(stream, 400,
            &err_json("invalid", "cmd required, e.g. {\"cmd\":\"users list\"}"));
        return;
    }
    if words[0] == "serve" {
        respond_json(stream, 400,
            &err_json("invalid", "serve is CLI-only"));
        return;
    }
    // args object + any other top-level fields (args win).
    let mut args = obj(vec![]);
    if let J::Obj(pairs) = &body {
        for (k, v) in pairs {
            if !matches!(k.as_str(), "cmd" | "command" | "args") {
                set_field(&mut args, k, v.clone());
            }
        }
    }
    if let Some(J::Obj(pairs)) = body.get("args") {
        for (k, v) in pairs {
            set_field(&mut args, k, v.clone());
        }
    }
    match api::dispatch(&words, &args) {
        Ok(j) => {
            let status = if j.get_bool("ok") { 200 } else { 400 };
            respond_json(stream, status, &j);
        }
        Err(e) => {
            let status = match e.code.as_str() {
                "not_found" => 404,
                "unauthorized" => 401,
                _ => 400,
            };
            respond_json(stream, status, &e.to_json());
        }
    }
}

fn set_field(j: &mut J, key: &str, val: J) {
    if let J::Obj(pairs) = j {
        for p in pairs.iter_mut() {
            if p.0 == key { p.1 = val; return; }
        }
        pairs.push((key.to_string(), val));
    }
}

fn handle_sub(stream: &mut TcpStream, req: &Req, raw_token: &str) {
    let token = pct_decode(raw_token.trim_matches('/'));
    let st = state::load();
    let user = st.users.iter()
        .find(|u| (!u.sub_token.is_empty() && u.sub_token == token)
            || u.uuid == token)
        .cloned();
    let user = match user {
        Some(u) if u.enabled && u.sub_enabled && !u.expired()
            && !u.traffic_exceeded() => u,
        _ => {
            // Same response for unknown/disabled/expired/exhausted.
            respond_json(stream, 404,
                &err_json("not_found", "subscription not found"));
            return;
        }
    };
    let format = req.query_get("format")
        .filter(|v| ["base64", "plain", "singbox", "clash"].contains(&v.as_str()))
        .unwrap_or_else(|| {
            if st.settings.format.is_empty() { "base64".to_string() }
            else { st.settings.format.clone() }
        });
    let cf = services::cloudflared_hostname(&st);
    let content = sub::render(&st, &user, &format, cf.as_deref());
    let ctype = if format == "singbox" {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    respond_extra(
        stream,
        200,
        ctype,
        content.as_bytes(),
        &[
            (
                "Subscription-Userinfo".to_string(),
                crate::usage::subscription_userinfo(&user),
            ),
            ("Profile-Title".to_string(), user.name.clone()),
            (
                "Profile-Update-Interval".to_string(),
                "12".to_string(),
            ),
        ],
    );
}

// Keep ApiErr referenced for dispatch error type documentation.
#[allow(dead_code)]
fn _err_type(_: &ApiErr) {}
