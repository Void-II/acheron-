# Acheron v0.1.0 — shared build spec (all agents follow exactly)

Own code, fresh. Zero dependencies, Rust std only. Edition 2021. Binary `acheron`.
State dir: `$ACH_HOME` or `~/.acheron`. Layout: state.json, etc/sing-box.json,
etc/certs/, bin/ (helpers), logs/, run/ (pidfiles), services.conf.

## Modules (file ownership — do not edit others' files)
- Agent A: src/json.rs, src/util.rs, src/model.rs, src/state.rs, src/singbox.rs, src/sub.rs
- Agent B: src/main.rs, src/api.rs, src/http.rs
- Agent C: src/helpers.rs, src/dns.rs, src/services.rs, install.sh, README.md, docs/api.md
- Cargo.toml already written by coordinator. lib.rs NOT used; main.rs declares mods.

## json.rs
pub enum J { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<J>), Obj(Vec<(String,J)>) }
impl J: parse(&str)->Result<J,String>; stringify(&self)->String; pretty(&self)->String;
 get(&self,k:&str)->Option<&J>; get_str(k)->&str ("" default); get_i64(k)->i64; get_bool(k)->bool;
 get_arr(k)->&[J]; as_str(&self)->&str; as_i64; as_bool; is_null; obj builder helper:
 pub fn obj(pairs:Vec<(&str,J)>)->J; pub fn s(&str)->J; pub fn n(i64)->J; pub fn b(bool)->J; pub fn arr(Vec<J>)->J;
Unicode/emoji safe, escape control chars, parse \u surrogate pairs.

## util.rs
home_dir()->PathBuf (ACH_HOME or ~/.acheron); now_unix()->i64; rand_hex(n)->String (from /dev/urandom);
uuid4()->String; b64_encode(&[u8])->String; b64_decode(&str)->Result<Vec<u8>,String> (std+urlsafe, pad-tolerant);
sha256_hex(&[u8])->String (own impl); pct_encode(&str)->String (fragment: keep unreserved -._~ and /? encode rest incl space,emoji);
slug(&str)->String (ascii id from name, emoji dropped, fallback "item"); valid_name, valid_host;
write_atomic(path,&str); read_file_or(path,default)->String; ensure_dirs().

## model.rs — plain structs + to_json/from_json each
User {id,name,uuid,enabled,expiry_unix(0=never),traffic_limit_bytes(0=unlim),used_bytes,sub_enabled,sub_token,outbound_group:String(""=inherit inbound),created}
Inbound {id,name,protocol,port,enabled,sni,path,service_name,host,outbound_group,cert_fingerprint,cert_pem,cert_key_pem,extra:J}
 protocols: vless-reality|vless-ws|vless-grpc|vmess-ws|vmess-tcp|trojan|shadowsocks|anytls|hysteria2|tuic
Outbound {id,name,kind,enabled,host,port,username,password,uuid,flow,security,sni,fingerprint,public_key,short_id,transport,path,service_name,ws_host,region,profiles:Vec<Profile>,wg_config,ovpn_config,extra:J}
 kinds: direct|socks|http|wireguard|awg|openvpn|xray|tor|psiphon|warp
 Profile {name,wg_config}
Group {id,name,strategy(urltest|selector|fallback),members:Vec<String>(outbound ids),selected:String}
Settings {host,port,sni,fingerprint,flow,remark_template,format(base64|plain|singbox|clash)}
DnsTunnel {id,name,kind(dnstt|slipstream|vaydns),domain,listen_port,upstream_port,enabled}
Cloudflared {enabled,mode(quick|token),token,hostname,target_port}
State {version,users,inbounds,outbounds,groups,settings,dns_tunnels,cloudflared,api_token,engine_port,public_host,sandbox}
impl State: load()->State (state.json or default with direct outbound + default group), save(), 
 find_user/inbound/outbound/group by id-or-name, validate() -> Result<(),String>
 (port conflicts incl engine/ssh-ish, dup names per collection, group members exist, strategy valid)

## state.rs
pub fn load() -> State; pub fn save(&State)->Result<(),String>; backup_json(&State,secrets:bool)->J;
restore(&J)->Result<State,String>; public views: user_public/inbound_public/outbound_public/group_public (secrets masked, has_* flags, profile_names/count, cert_fingerprint+cert_pinned, no PEM/key/password/uuid-of-outbound)

## singbox.rs
pub fn generate(&State)->J  // full sing-box config
- inbounds: per enabled inbound, users = enabled non-expired users (uuid/name; ss password=uuid), reality needs keys: generate/store in inbound.extra (private_key/public_key/short_id) via helpers::x25519? NO crypto deps: if missing, generate placeholder? Reality keypair: use `sing-box generate reality-keypair` if binary present else error in sync report. Store extra.reality_private/public/short_id.
- TLS inbounds (ws/grpc/trojan/anytls/hy2/tuic/vmess-ws): cert from inbound.cert_pem/key; if missing generate self-signed via openssl CLI if present else sync error naming it; fingerprint=sha256 of DER (parse PEM b64).
- outbounds: direct/socks/http/wireguard(endpoints, multi-profile urltest group tag=out-<id>, interrupt_exist_connections=false)/warp(=wireguard profile)/xray/socks-to-helper/tor(socks 127.0.0.1:9050)/psiphon(socks 19081)/awg(socks to wireproxy port from extra.socks_port)/openvpn(socks extra.socks_port). Helper kinds route via local socks with deterministic ports: awg 19100+idx, openvpn 19200+idx, xray 19300+idx.
- groups: urltest/selector outbound per group (tag grp-<id>); fallback = urltest with tolerance 0? sing-box has no fallback: implement fallback as selector + health note, or urltest interval 10s. Document.
- route: rules per inbound+user: auth_user + inbound tag -> user group or inbound group or default; final = default group/direct. Fail-closed: group with no enabled members -> block outbound.
- clash_api experimental 127.0.0.1:19090 for traffic/delay.
pub fn sync(&State)->J // generate, write etc/sing-box.json, if sing-box binary present run `sing-box check`, report {ok,config_verified,error}; never fake.

## sub.rs
pub fn user_links(&State,&User)->Vec<Link> ; Link{remark,url,singbox:J,clash:String}
 per enabled inbound: build link (vless/vmess/trojan/ss/anytls/hy2/tuic), pinSHA256 for TLS links, emoji remark verbatim pct-encoded, remark template {user}{outbound}{inbound} empty->inbound name; CF variants when cloudflared running+hostname (caller passes cf_hostname:Option<&str>): ws inbounds gain · CF variant host:443.
pub fn render(&State,&User,format,cf)->String (base64|plain|singbox|clash)
pub fn check(&State,token_or_uuid)->J

## helpers.rs (Agent C)
pub fn ensure_helper(name)->Result<PathBuf,String> // pinned download+sha256 via curl, clear error offline
 helpers: sing-box, xray, wireproxy-awg, openvpn(static?), tor, psiphon, cloudflared, dnstt-server, slipstream-server, vaydns
pub fn helper_status()->J; pub fn start_helper/stop_helper for tor/psiphon/awg/openvpn/xray outbound instances (pidfiles run/, logs/, idle sleep: last_used tracking file, sleep after 10min psiphon/30 tor — implement check fn)
pub fn test_outbound(&State,&Outbound)->J // exit ip via curl through socks/direct, per-profile for WG via clash delay if available; honest errors

## dns.rs (Agent C)
pub fn validate(&DnsTunnel)->Result<(),String>; start/stop/status per tunnel (helper binary, args per kind, pidfile, log); document NS delegation in docs.
 dnstt: dnstt-server -udp :port -privkey-file ... domain upstream
 slipstream: slipstream-server --dns-listen-port --domain --target-address
 vaydns: vaydns-server -domain -listen -upstream
 Key generation where tool supports; stub-tolerant clear errors.

## services.rs (Agent C)
pidfile helpers, start/stop/restart/status for singbox/panel-api/cloudflared/helpers; nuclear stop/start;
cloudflared: config in State, quick/token, URL parse from log, status J, enable/disable/restart;
self_update(): detached curl installer with saved env, state file, check fn. logs tail fn.

## api.rs + main.rs (Agent B)
CLI: `acheron <cmd>` human + `acheron api <cmd>` JSON one-object stdout, errors {ok:false,error,code} exit1.
Commands: status|health|version, users list|get|add|edit|remove, inbounds list|create|edit|remove|enable|disable,
 outbounds list|get|create|edit|remove|test|activate|sleep|wake|export|import, groups list|create|edit|remove,
 sub fetch|check, sub-settings get|set, dns list|create|edit|remove|start|stop|status,
 cloudflared status|set|enable|disable|restart, logs, services, update [--check], backup, restore,
 serve [--port] (HTTP API), sync, help.
Flags + --stdin/--json partial payloads, --secrets. After mutations: validate+save+sync, include sync report.
activate = set default group selected / make outbound sole default? Define: sets settings default outbound via default group selected.
sleep/wake = helper stop/start for helper kinds; for others ok no-op note.

## http.rs (Agent B)
Std TcpListener HTTP/1.1 server: GET /health, POST /api {cmd,args...} with Authorization: Bearer <api_token> (generate+store if empty, print on serve start), GET /sub/<token>. JSON responses. Document HTTPS via cloudflared tunnel/reverse proxy (no TLS in std).
