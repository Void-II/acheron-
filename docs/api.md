# Acheron API reference (v0.3.2)

For panel integration (e.g. a Vercel panel). Two transports, same commands:

1. **CLI JSON**: `acheron api <cmd> [args] [--flags]` prints exactly one JSON
   object on stdout. Errors: `{"ok":false,"error":"...","code":"..."}` and
   exit code 1.
2. **HTTP**: `acheron serve [--port N]` (default from state `engine_port`,
   installer default 12080).
   - `GET /health` → `{"ok":true,...}` (no auth)
   - `POST /api` with `Authorization: Bearer <api_token>` and JSON body
     `{"cmd":"users list", ...}` — `cmd` is the same command string as the
     CLI; remaining fields are the payload (equivalent to `--json`).
   - `GET /sub/<token>` → subscription body for that user's sub token
     (format from sub-settings; `?format=base64|plain|singbox|clash`),
     with `Subscription-Userinfo: upload=<upload_bytes>;
     download=<download_bytes>; total=<limit>; expire=<expire_at>`
     and `Profile-Title` headers.
     Expired/traffic-exhausted users get the same 404 as unknown.

The API token is generated and stored in state on first `serve` and printed
at startup. The HTTP server is plain HTTP/1.1 (Rust std only, no TLS): bind
loopback and put it behind `ssh -L`, a cloudflared tunnel, or a reverse
proxy. Never expose it raw — the bearer token is the only auth.

Human CLI (`acheron <cmd>`) mirrors the same commands with readable output;
panels should use `acheron api …` or HTTP.

## Conventions

- Ids: every user/inbound/outbound/DNS tunnel has `id` (slug) and
  `name`. Lookups accept id **or** name.
- Payloads: flags (`--name alice --port 25338`) or `--json '{...}'` /
  `--stdin` with a partial JSON object. Edit commands merge the payload into
  the existing record; omitted fields are unchanged.
- Secrets are masked in list/get views (`has_password`, `has_token`,
  `profile_names`, `cert_fingerprint`, `cert_pinned`, …). Pass `--secrets`
  (CLI) / `"secrets":true` (HTTP) only when the panel truly needs raw values.
- After every mutation the server validates state (port conflicts incl.
  engine port, duplicate names per collection, attached outbounds exist,
  routing_mode valid), saves `state.json`, regenerates `etc/sing-box.json`,
  restarts a running sing-box when its config changed (report field
  `singbox.action`: `restarted|unchanged|stopped|kept-last-working`), runs
  `sing-box check` when the binary is present, and includes a sync report:
  `"sync":{"ok":true,"config_verified":true,"error":""}`.
  `config_verified:false` means the binary was missing/unrunnable — it is
  never faked.
- Emoji in names/remarks round-trip verbatim (percent-encoded in links).

## Commands

### Status / core

| Command | Notes |
|---|---|
| `status` / `health` / `version` | version, counts, services, helpers, `ports` map, `watchdog` |
| `bootstrap` (`setup`) | default setup WS+Reality(+MTProto)+user+direct, auto ports, sub ready; idempotent. Payload: `host`, `user_name`, `ws_port`, `reality_port`, `mtproto`, `mtproto_port`, `sni`, `path`, `start` |
| `ports [list]` | port map: `owned[]` (listening/owner_running/conflict), `listening[]`, `reserved[]`, `suggested[]` |
| `ports suggest [--count N] [--start N]` | free ports avoiding SSH/panel/inbounds/reserved/listening (try-bind verified) |
| `ports check <port>` | `{free,listening,bindable,owner,reason}` |
| `ports reassign <inbound> [--port N\|--force]` | move inbound; conflict = `code:"port_conflict"` naming the owner; no port + free current = unchanged |
| `watchdog [status]` / `watchdog tick` | restart counters/backoff per service; tick = one pass now |
| `usage [status]` / `usage sync` | per-user usage; sync polls clash_api now (see Traffic) |
| `sync` | regenerate + verify sing-box config, returns sync report |
| `logs [service] [--lines N]` | tail `logs/<service>.log` (default panel-api/singbox) |
| `services [status]` | singbox, panel-api, cloudflared, wsfront, dns, helpers |
| `services start\|stop\|restart <name>` | `singbox\|panel-api\|cloudflared\|wsfront\|mtproto[:<id>]\|dns:<id>\|helper:<outbound-id>` |
| `services nuclear-stop` | stop cloudflared, DNS, helpers, sing-box (panel API stays up) |
| `services nuclear-start` | start sing-box, enabled helpers, enabled DNS, cloudflared if enabled |
| `update [--check]` | detached self-update / version check (see below) |
| `backup [--secrets]` | archive JSON v2 (masked unless `--secrets`) |
| `backup export [--out path]` | write full archive (secrets+certs+checksum) to a 0600 file; result has path/checksum/counts only, no secrets |
| `backup verify --file path` | verify version+checksum+state without applying |
| `restore` (`--stdin`/`--json`/`--file`) | verify checksum (`code:"checksum_mismatch"`), replace state, validate+sync |

### Users

`users list|get <id>|add|edit <id>|remove <id>|reset-usage <id>`

Fields: `name`, `uuid` (generated if omitted), `enabled`, `expire_at`
(aliases `expires_at`, `expiry_unix`, 0 = never),
`traffic_limit_bytes` (alias `limit_bytes`, 0 = unlimited),
`used_bytes` (= `upload_bytes` + `download_bytes`, all three in
list/get), `remaining_bytes` (read-only),
`sub_enabled`, `sub_token` (generated), and the attachment fields
`outbounds` / `selected_outbound` / `routing_mode` (see Routing below;
empty `outbounds` = inherit from inbound).

```sh
acheron api users add --json '{"name":"alice","traffic_limit_bytes":10737418240}'
acheron api users edit alice --json '{"enabled":false}'
```

### Inbounds

`inbounds list|create|edit <id>|remove <id>|enable <id>|disable <id>`

Fields: `name`, `protocol`, `port`, `enabled`, `sni`, `path`,
`service_name`, `host`, `outbounds`, `selected_outbound`, `routing_mode`,
`extra` (protocol-specific JSON).

Protocols: `vless-reality`, `vless-ws`, `vless-grpc`, `vless-xhttp`,
`vmess-ws`, `vmess-tcp`, `trojan`, `shadowsocks`, `shadowtls`,
`anytls`, `hysteria2`, `tuic`, `mtproto`. `port` omitted/0/`"auto"`
auto-assigns a free port; edit with `"port":"auto"` reassigns.

- `vless-xhttp`: Xray-front-owned (sing-box has no XHTTP transport).
  Path fallbacks to loopback Xray XHTTP inbounds (base + one
  random-path variant per attached outbound, same UUID), exiting via
  per-user SOCKS into sing-box `auth_user` routing. Links
  `type=xhttp&security=tls&host=..&path=..&mode=auto&sni=..&fp=chrome&pcs=..&encryption=none`;
  CF twin `mode=stream-up`, no pcs/insecure. packet-up cannot
  traverse exact-path fallbacks (verified live) and is not emitted.
  No sing-box-format entry; clash `network: xhttp`. `extra.mode`
  overrides direct-link mode. Service name `wsfront` (alias
  `xhttpfront`); status lists `fronts[]` with kind ws|xhttp.
- `shadowtls`: sing-box native v3 (pin 1.13.8; AnyTLS also needs
  >= 1.12 — the old 1.11.15 pin rejected the whole config).
  `sni` = handshake front domain (default `www.microsoft.com`,
  self-heals), `extra.handshake_port` (default 443), `extra.method`
  (default `aes-256-gcm`). Detour to a loopback Shadowsocks inbound;
  same UUID is the password on both layers. Link is SIP002
  `ss://...?plugin=shadow-tls;host=..;password=..;version=3`;
  sing-box format emits SS + shadowtls detour pair; clash plugin
  form. No path variants (attachment routing only), same for AnyTLS.

- Reality keys are generated with `sing-box generate reality-keypair` when
  the binary is present and stored in `extra`
  (`reality_private`/`reality_public`/`short_id`); without the binary sync
  reports the error instead of inventing keys.
- TLS inbounds (ws/grpc/trojan/anytls/hy2/tuic/vmess-ws) use
  `cert_pem`/`cert_key_pem`; if absent a self-signed cert is generated via
  the `openssl` CLI (sync error naming it if openssl is missing).
  `cert_fingerprint` is the SHA-256 of the DER cert; share links carry
  `pcs=<hex>` (order e.g. `type=ws&security=tls&host=..&path=%2Fws&sni=..&fp=chrome&pcs=..&encryption=none`),
  never `pinSHA256`, never allowInsecure/insecure (omitted entirely when
  no fingerprint yet). JSON formats keep format-specific pin fields
  (vmess JSON `pinSHA256`, sing-box `certificate`, clash `fingerprint:`).
  Reality SNI: default `www.microsoft.com`, self-heals on load/sync if
  empty/IP/localhost/own hostname — never in config or links.
- `mtproto` inbounds run as pinned mtg 2.3.0 sidecars (excluded from
  sing-box; no users needed). `sni` = fake-TLS front domain (default
  `www.microsoft.com`); secret `ee`+32hex+domain-hex is generated once,
  stored in `extra.mtproto_secret`, stable across sync/restart;
  `--regenerate-secret` rotates, explicit `mtproto_secret` sets it.
  List/get include `tg_link` (`tg://proxy?server=<settings.host>&port=<port>&secret=<secret>`)
  and `mtproto_secret`. Plain/base64 subs include the tg line;
  singbox/clash omit it. Lifecycle: `services start|stop|restart
  mtproto[:<id>]`, nuclear start/stop, autostart with `serve`, logs
  `logs/mtproto-<id>.log`. Helper download failure = named error in the
  mutation's `mtproto` report (fail closed, inbound does not run).

### Outbounds

`outbounds list|get <id>|create|edit <id>|remove <id>|test <id>|activate <id>|sleep <id>|wake <id>|export [id]|import`

Fields: `name`, `kind`, `enabled`, `host`, `port`, `username`, `password`,
`uuid`, `flow`, `security` (`tls`/`reality`/""), `sni`, `fingerprint`,
`public_key`, `short_id`, `transport` (`tcp`/`ws`/`grpc`), `path`,
`service_name`, `ws_host`, `region`, `profiles:[{name,wg_config}]`,
`wg_config`, `ovpn_config`, `extra`.

Kinds: `direct`, `socks`, `http`, `wireguard`, `awg`, `openvpn`, `xray`,
`tor`, `psiphon`, `warp`.

- `wireguard`/`warp`: multi-profile; profiles run under a urltest group
  (`out-<id>`), `interrupt_exist_connections=false` — a live connection
  keeps its profile/exit IP, the next connection re-picks fastest.
  Adding profiles appends; it never overrides existing ones.
- Helper kinds route through a local SOCKS port, deterministic by outbound
  index: tor `9050+n`, psiphon `18081+n` (n = same-kind index), awg `19100+idx`, openvpn `19200+idx`,
  xray `19300+idx` (`extra.socks_port` overrides awg/openvpn/xray).
- `xray`: `extra.protocol` = `vless|vmess|trojan|shadowsocks|socks|http`
  (default vless); a local xray process exposes SOCKS for sing-box.
- `awg`: `wg_config` (or first profile) is written for wireproxy-awg with a
  `[Socks5]` section appended if missing. AmneziaWG parameters in the config
  are preserved verbatim.
- `openvpn`: see limitations — needs TUN/root in practice.
- `psiphon`: `region` → `EgressRegion`, full bootstrap config generated;
  `extra.propagation_channel_id` / `extra.sponsor_id` override defaults.
  `tor`: `region`/`extra.country` → `ExitNodes {cc}` + `StrictNodes`.
- `activate <id>`: enables the outbound and attaches+selects it on every
  inbound (preserving each inbound's other attachments and routing_mode);
  users with their own attachment are untouched. Returns
  `{activated, inbounds:[ids], users:[ids]}`.
- `sleep`/`wake`: stop/start the helper process (no-op note for non-helper
  kinds). Attached helpers auto-start and never idle-sleep; unattached
  tor idle-sleeps after 30 min, psiphon after 10 min.
- `test <id>`: `{ok, exit_ip, latency_ms, error, profiles[]}`. Direct /
  socks / http / helper kinds probe `https://api.ipify.org` through the
  proxy with curl; a stopped helper is woken by the test itself. WireGuard/WARP probe sing-box clash_api delay
  (`127.0.0.1:19090`), per-profile when tags exist; exit IP is not reported
  for WG.
- `export`/`import`: outbound JSON (secrets only with `--secrets` on export;
  import accepts one object or an array, appends with fresh ids on clash).

### Routing (direct attachment, no groups)

There is no group concept in state/API/CLI/sub since 0.2.4
(`groups …` returns a named `unknown_command` error). Each user and
inbound directly carries:

```json
{"outbounds": ["direct", "socks1"],
 "selected_outbound": "socks1",
 "routing_mode": "selector"}
```

- `outbounds`: attached outbound ids (names accepted on input, stored
  as ids). `[]` clears: a user then inherits the inbound's attachment;
  an inbound with `[]` routes to `direct`.
- `selected_outbound`: selector default; must be attached (an
  unattached value resets to the first attached; setting it with no
  attachment attaches just that outbound).
- `routing_mode`: `selector` | `urltest` | `fallback` (fallback =
  fast urltest, sing-box has no true fallback).
- Deltas: `add_outbounds` / `remove_outbounds`. Input aliases from
  older panels (`outbound_ids`, `attached_outbounds`, `members`,
  `selected`, `strategy`, `add_members`, `remove_members`) are still
  accepted; responses only ever carry the canonical fields.
- Effective routing: user attachment → inbound attachment → direct.
  The sub contains one base config per enabled inbound, always with
  the user's own UUID, plus (WS only) one random-path config per
  attached outbound and a CF twin per WS config. sing-box routes
  `auth_user` to the effective attachment; `route.final` is `block`,
  and an attachment with no enabled outbound yields no config
  (fail-closed).
- Migration: a pre-0.2.4 `state.json` (`groups[]` +
  `user.outbound_group` / `inbound.outbound_group`, e.g. a
  panel-created `panel-user-x` group) is migrated on first load and
  written back: each referencing user/inbound gets the group's
  members/selected/strategy as
  `outbounds`/`selected_outbound`/`routing_mode`; the old default
  group is copied onto inbounds without their own attachment.
  Unreferenced non-default groups are dropped. UUIDs never change.
- Inbound/DNS ports must not collide with another inbound (any
  protocol), the panel API port (`engine_port`/`ACH_PORT`/
  `etc/install.env`) or the SSH port
  (`ssh_port`/`ACH_SSH_PORT`/`SSH_CONNECTION`) — create/edit/enable
  and sync reject collisions by name before anything starts.
- Cloudflare tunnel origin (dashboard, named tunnels): service
  `https://localhost:<ws-port>`, No TLS Verify ON, **HTTP2 Origin
  OFF** (the Xray wsfront speaks ALPN `http/1.1`; an h2-only origin
  handshake is rejected), HTTP Host Header and Origin Server Name
  empty. `cloudflared status` reports `origin_service`,
  `origin_no_tls_verify`, `origin_http2` as the required values.
  CF links are exactly
  `type=ws&security=tls&host=<tunnel>&path=%2F<random>&sni=<tunnel>&fp=chrome&encryption=none`
  (no `pcs`, no allowInsecure).

### Subscriptions

| Command | Notes |
|---|---|
| `sub fetch <user> [--format base64\|plain\|singbox\|clash]` | links for every enabled inbound |
| `sub check <token-or-uuid>` | `{ok, user, enabled, expiry, used/limit, …}` |
| `sub-settings get\|set` | `host`, `port`, `sni`, `fingerprint`, `flow`, `remark_template`, `format` |

Remark template placeholders: `{user}`, `{outbound}`, `{inbound}`; empty
template names a variant by its outbound name alone and the base by the
selected outbound (inbound name alone when no outbound variants are
emitted) — no inbound prefix, no `· CF` suffix (0.3.1); `{outbound}`
renders the selected member. When cloudflared is running with a
hostname, WS inbounds gain an extra CF variant link with the identical
clean name (host:443 via the Cloudflare edge); clash dedupes identical
names with a superscript number (¹²³). HTTP: `GET /sub/<token>`.

### DNS tunnels

`dns list|create|edit <id>|remove <id>|start <id>|stop <id>|status [id]`

Fields: `name`, `kind` (`dnstt|slipstream|vaydns`), `domain`,
`listen_port`, `upstream_port`, `enabled`.

Server commands (helper binary from `$ACH_HOME/bin` or PATH; see helper
download notes):

- dnstt: `dnstt-server -udp :<listen_port> -privkey-file etc/dns/<id>/server.key <domain> 127.0.0.1:<upstream_port>`
  Keypair auto-generated once (`-gen-key`); the public key (hex) is returned
  in `dns status` as `public_key` — clients need it.
- slipstream: `slipstream-server --dns-listen-port <listen_port> --domain <domain> --target-address 127.0.0.1:<upstream_port>`
- vaydns: `vaydns-server -domain <domain> -listen :<listen_port> -upstream 127.0.0.1:<upstream_port>`

`upstream_port` is a local TCP service the tunnel stream connects to —
typically a sing-box inbound port (e.g. a VLESS-WS/TCP inbound bound to
loopback). The DNS side carries the stream; the inbound protocol runs inside
it.

#### NS delegation (required)

You need a domain you control, e.g. `example.com`, and a host record for the
server. Delegate a subdomain to the tunnel server:

```
; A record for the server itself (its public IP)
ns1.example.com.        A     203.0.113.10
; delegate the tunnel subdomain to that nameserver
t.example.com.          NS    ns1.example.com.
```

Then create the tunnel with `domain = t.example.com` and
`listen_port = 53` (or forward public UDP/53 to `listen_port` — in a
sandbox without root/53, use whatever UDP port is exposed and point the
forwarder/NAT at it; if the sandbox exposes no UDP, DNS tunnels cannot work
there). Clients query `*.t.example.com`; resolvers recurse to your server.
Keep TTLs low while testing. Verify from outside:

```sh
dig @ns1.example.com test.t.example.com TXT   # should reach the tunnel server
acheron api dns status <id>                  # running, pid, public_key (dnstt)
tail -f ~/.acheron/logs/dns-<id>.log
```

### Cloudflared

`cloudflared status|set|enable|disable|restart`

State: `enabled`, `mode` (`quick|token`), `token`, `hostname`,
`target_port` (local WS inbound port for quick mode).

- **quick**: `cloudflared tunnel --url http://127.0.0.1:<target_port>`;
  the `https://*.trycloudflare.com` URL is parsed from the log and returned
  as `url`/`hostname` in status. Hostname changes every restart.
- **token**: named tunnel from the Cloudflare dashboard;
  `cloudflared tunnel run` with the token passed via `TUNNEL_TOKEN` env
  (not argv). Set `hostname` to the tunnel's public hostname so sub CF
  variants use it.
- Status: `{enabled, mode, running, pid, hostname, url, target_port,
  has_token, helper_present}`. CF sub variants appear only while the tunnel
  is actually running with a known hostname.

### Helpers

`status` includes helper presence. Downloads are version-pinned
(sing-box 1.13.8, xray 25.3.6, cloudflared 2026.12.2 with pinned SHA-256; an older managed cloudflared is re-downloaded on sync/ensure) from upstream GitHub
releases via curl. SHA-256 is verified when configured
(`ACH_SHA256_<NAME>` env or `etc/helper-checksums.conf` with
`name=<hex>` lines); `ACH_REQUIRE_CHECKSUM=1` refuses unverified downloads.

Pinned: psiphon (exact upstream commit + SHA-256, linux x86_64 only),
wireproxy-awg v1.0.18 (+ published SHA-256s). No pinned URL (install on
PATH / into `$ACH_HOME/bin`, or set `ACH_HELPER_URL_<NAME>`): `openvpn`,
`tor`, `dnstt-server`, `slipstream-server`, `vaydns`. Errors name the missing
binary, the expected path, and the env var — never a fake success.

### Update

- `update --check`: compares current version with `ACH_LATEST_VERSION`,
  the body of `ACH_VERSION_URL`, or by default the latest GitHub release
  tag of Void-II/acheron-. `update_available` only when strictly newer.
- `update [--force]`: detached installer run, zero setup — defaults
  `ACH_INSTALL_URL=https://raw.githubusercontent.com/Void-II/acheron-/main/install.sh`,
  `ACH_RELEASE_URL=https://github.com/Void-II/acheron-/releases/latest/download/acheron-linux-x86_64`
  (env overrides), saved env in `etc/update.env`, log `logs/update.log`.
  Concurrent update refused (lockfile+pid). Installer verifies asset
  version before swap + running version after; not-newer asset is
  reported as not-updated unless `--force`. State preserved; panel API
  restarted by the installer.

## HTTP examples (Vercel panel)

```js
const r = await fetch(`${ACHERON_URL}/api`, {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${process.env.ACHERON_TOKEN}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ cmd: "users add", name: "alice" }),
});
const j = await r.json(); // {ok:true, user:{...}, sync:{...}}
```

Keep `ACHERON_URL` behind a tunnel/reverse proxy with TLS; the token must
stay server-side (never ship it to the browser).

## Sandbox notes

- No root/systemd: pidfiles in `run/`, logs in `logs/`, detached processes.
  After a sandbox reboot: re-run `install.sh` (state preserved) or start
  `acheron serve` + `acheron api services nuclear-start`.
- Bind the panel API to loopback; reach it via `ssh -L` or cloudflared.
- Fixed local ports: clash_api `127.0.0.1:19090`, xray stats api
  `127.0.0.1:19094`, tor 9050+n, psiphon 18081+n, awg 19100+idx,
  openvpn 19200+idx, xray 19300+idx, front/shadowtls loopbacks
  19400+. Validation rejects inbound/DNS/engine/SSH/reserved port
  conflicts with `code:"port_conflict"`. `ports` commands read
  `/proc/net/tcp{,6}` + try-bind (no `ss`/`ip` needed).
- Watchdog: `serve` ticks every `ACH_WATCHDOG_SECS` (default 5):
  dead-but-desired sidecars (pidfile present = started, absent =
  deliberately stopped) restart with exponential backoff
  (`ACH_WATCHDOG_BACKOFF_SECS` base, 60s cap, 10 consecutive
  failures then exhausted until manual start). Covers singbox,
  wsfront/xhttpfront, cloudflared (if enabled), mtproto, dns,
  attached helpers. State `run/watchdog.json`, log
  `logs/watchdog.log`, status in `status.watchdog`.
- Traffic (0.3.2): real per-user counting via sing-box clash_api
  `/connections`. The pinned official sing-box 1.13.8 has no
  `with_v2ray_api` (enabling `experimental.v2ray_api` is fatal),
  but clash_api tracks exact upload/download per open connection;
  it has no user field, so Acheron emits one single-`auth_user`
  route rule per (inbound, user) — base, WS/XHTTP variants,
  ShadowTLS detour — and attributes by the matched rule echoed in
  each connection. `serve` polls every `ACH_USAGE_POLL_MS`
  (default 250; watchdog tick and `usage sync` poll too, lock-
  serialized), deltas accumulate into persisted
  `upload_bytes`/`download_bytes`/`used_bytes` in `state.json`
  (baselines `run/usage-connections.json`; counter resets/core
  restarts handled). Xray stats are not polled (XHTTP/WS-variant
  traffic already passes a sing-box route rule; polling both
  would double-count). Limits: connections that open+close
  between polls and tail bytes after the last poll are missed
  (approximate, tightest on long-lived flows); MTProto sidecar
  traffic is not counted; no counting while `serve` is down.
  `usage sync` returns `{added_bytes, added_upload_bytes,
  added_download_bytes, sources:{clash_api:{reachable,
  connections, attributed_bytes, unattributed_bytes,
  download_total, upload_total, error}, xray_stats:{...}},
  users:[{id,name,added_*,used_bytes,upload_bytes,
  download_bytes,traffic_limit_bytes,limit_bytes,
  remaining_bytes,expire_at,expires_at,expiry_unix,expired,
  traffic_exceeded,subscription_userinfo}], limitation}`.
  Enforcement: at/over `traffic_limit_bytes` or past `expire_at`
  the user leaves generated configs on next sync (watchdog tick
  re-syncs on active-set change), sub fetch 404s,
  `users reset-usage <id>` zeroes all three counters.
- DNS tunnels need inbound UDP; OpenVPN needs TUN/root in practice; tor and
  psiphon are the RAM-heavy helpers (hence idle sleep).

## Honest stubs / limitations

- Checksums for pinned helpers are verified-if-configured, not shipped
  (we do not invent upstream hashes). `ACH_REQUIRE_CHECKSUM=1` enforces.
- openvpn/tor/dnstt/slipstream/vaydns: no pinned download URL (see
  Helpers). Psiphon/wireproxy-awg are pinned with SHA-256.
- OpenVPN outbound will usually fail in a no-root sandbox (TUN); the start
  error includes the log tail. `extra.openvpn_args` supported.
- Psiphon ships public-client bootstrap defaults; `extra.propagation_channel_id`/`sponsor_id` override.
- Attached helpers auto-start on sync/mutation/serve and never
  idle-sleep; unattached tor/psiphon idle-sleep via periodic check.
- WG test reports clash delay, not exit IP.
- slipstream/vaydns key material: server defaults; only dnstt key
  generation is implemented.
- HTTP API has no TLS (std-only) — tunnel/proxy it.
- XHTTP packet-up cannot traverse the exact-path Xray front;
  CF XHTTP twins are stream-up and untested through a real tunnel.
- Per-user byte counting is clash_api poll-based and approximate
  for short-lived connections (see Traffic above).
