# Acheron v0.3.2

CLI/API-only server panel: sing-box core, no root, no systemd, zero
dependencies (Rust std only, edition 2021). Built for sandboxes and small
hosts where you have SSH + a few ports and nothing else. A separate panel
(e.g. on Vercel) drives it over the HTTP API or by running
`acheron api <cmd>` over SSH — see [docs/api.md](docs/api.md).

## What it does

- **Users** with UUID, enable/disable, expiry, traffic limit, per-user sub
  token, directly attached outbounds.
- **Inbounds**: VLESS Reality / WS / gRPC, VMess WS / TCP, Trojan,
  Shadowsocks, AnyTLS, Hysteria2, TUIC, MTProto (fake-TLS via pinned
  `mtg` sidecar, `tg://proxy` link in plain/base64 subs). TLS inbounds get
  a self-signed cert (via `openssl` CLI) with `pcs=<hex>` in share links —
  never `pinSHA256`, never allowInsecure/insecure. Reality SNI defaults to
  `www.microsoft.com` and self-heals if empty/IP/own hostname.
- **Outbounds**: direct, SOCKS, HTTP, WireGuard (multi-profile, urltest),
  AmneziaWG (wireproxy-awg), OpenVPN, Xray, Tor, Psiphon, WARP.
  **Attachment** (no groups since 0.2.4): each user/inbound carries
  `outbounds: [ids]` + `selected_outbound` + `routing_mode`
  (selector/urltest/fallback); user attachment wins over inbound, empty
  inbound attachment = direct, fail-closed (no enabled attached outbound
  blocks instead of leaking direct). Old `groups[]` state migrates
  automatically on load.
- **Subscriptions**: base64 / plain / sing-box JSON / Clash, emoji remarks,
  remark template, Cloudflare variants when a cloudflared tunnel is up.
  WS inbounds also emit one config per attached outbound member — same
  user UUID, remark `inbound · outbound`, random stored path demuxed by
  an Xray front (`wsfront` service) to exactly that outbound; base path
  keeps attachment-selected routing. Reality/gRPC: base config only.
- **DNS tunnels**: dnstt / slipstream / vaydns servers with NS-delegation
  docs.
- **Cloudflared**: quick (`*.trycloudflare.com`) or token/named tunnel
  reverse proxy for WS inbounds — no Workers involved.
- **Helpers**: pinned downloads (sing-box, xray, cloudflared, psiphon,
  wireproxy-awg) extracted with a built-in zip/tar.gz extractor (no
  unzip/tar needed on bare sandboxes); attached tor/psiphon/awg helpers
  auto-start on sync/serve and stay running, unattached tor/psiphon
  idle-sleep (30 min / 10 min).
- **Services**: pidfile supervision for sing-box, panel API, cloudflared,
  DNS tunnels and helpers; nuclear stop/start; detached self-update.

## Install

```sh
# zero setup (bare sandbox, no git/cargo): downloads the latest release
curl -fsSL https://raw.githubusercontent.com/Void-II/acheron-/main/install.sh | ACH_PORT=2053 ACH_SANDBOX=1 sh

# from a source checkout (needs cargo):
ACH_FROM_SOURCE=1 ACH_PORT=12080 ACH_SANDBOX=1 sh install.sh
```

Environment: `ACH_HOME` (state dir, default `~/.acheron`, preserved across
updates), `ACH_PORT` (default `12080`), `ACH_HOST` (default `127.0.0.1`),
`ACH_SANDBOX=1`, `ACH_SRC`, `ACH_RELEASE_URL`, `ACH_RELEASE_SHA256`
(verified when set), `ACH_NO_START=1`.

The installer downloads the release asset by default (`ACH_RELEASE_URL`
overrides; raw binary / `.tar.gz` / `.zip` / local file), builds from
source only with `ACH_SRC`/`ACH_FROM_SOURCE=1` (or as fallback if the
download fails and cargo+source exist). It verifies the asset `--version`
before swapping and the running version after, reports honestly when the
asset is not newer (nothing swapped; `ACH_FORCE_UPDATE=1` reinstalls),
refuses concurrent runs, never overwrites `state.json`, stops the old
panel API by pidfile, swaps, restarts, and health-checks
`http://127.0.0.1:$ACH_PORT/health`. Saved `etc/install.env` supplies
port/host/sandbox defaults on update.

## Layout (`$ACH_HOME`, default `~/.acheron`)

```
state.json          all panel state (users/inbounds/outbounds/…)
services.conf       install-time env snapshot
install.sh          copy of the installer (used by self-update)
bin/                acheron + downloaded helpers (sing-box, xray, …)
etc/sing-box.json   generated sing-box config
etc/certs/          inbound certificates
etc/helpers/<id>/   per-outbound helper configs (tor data, psiphon, xray…)
etc/dns/<id>/       DNS tunnel keys (dnstt server.key/server.pub)
etc/helper-checksums.conf   optional name=<sha256> pins for helper downloads
etc/update.env      saved env for self-update
logs/               panel-api, singbox, cloudflared, helper-*, dns-*, update
run/                pidfiles + helper last-used stamps
```

## Quick start

```sh
~/.acheron/bin/acheron api status
~/.acheron/bin/acheron api users add --name alice
~/.acheron/bin/acheron api inbounds create --protocol vless-reality --port 25338
~/.acheron/bin/acheron api sync
~/.acheron/bin/acheron api sub fetch alice
~/.acheron/bin/acheron serve --port 12080   # HTTP API (token printed on start)
```

Every mutation validates, saves, and re-syncs the sing-box config; the sync
report (`{ok, config_verified, error}`) is included in the reply. If the
sing-box binary is missing it is downloaded (pinned) or the error says why
not — sync never claims verified when it is not.

## Sandbox notes

- No root/systemd: everything is a detached process + pidfile under
  `$ACH_HOME`. If the sandbox reboots, re-run `install.sh` (state is kept)
  or `acheron api services nuclear-start` plus `acheron serve`.
- Keep the panel API on loopback (`ACH_HOST=127.0.0.1`) and reach it with
  `ssh -L 12080:127.0.0.1:12080 host` or a cloudflared tunnel. The HTTP API
  is plain HTTP (std-only, no TLS); the bearer token is the only auth, so
  never expose it raw on a public port.
- Ports: panel API (default 12080), sing-box clash_api `127.0.0.1:19090`,
  tor SOCKS 9050+n, psiphon SOCKS 18081+n (per instance), helper SOCKS 19100+/19200+/19300+
  (awg/openvpn/xray by outbound index), plus your inbound and DNS-tunnel
  ports. DNS tunnels need UDP reachability on their listen port (or a
  forwarder); many sandboxes only expose TCP — check before delegating NS.
- RAM: sing-box + panel are small; tor/psiphon are the heavy helpers, which
  is why unattached ones idle-sleep; attached ones stay running.
- Terms: run this for your own devices. Sharing configs/sub links or running
  a public proxy/VPN for others is banned on typical free sandbox providers
  and risks suspension without notice.

## Honest stubs / limitations (v0.3.2)

- Helper downloads are version-pinned for sing-box (1.13.8), xray (25.3.6)
  and cloudflared (2026.12.2, with pinned per-arch SHA-256 from the
  upstream release notes; a managed cloudflared older than the pin is
  re-downloaded on sync/ensure and the tunnel restarted on it).
  SHA-256 is also verified **when configured** for other helpers
  (`ACH_SHA256_<NAME>` env or `etc/helper-checksums.conf`;
  `ACH_REQUIRE_CHECKSUM=1` refuses unverified downloads). We do not ship
  invented checksums.
- `openvpn`, `tor`, `dnstt-server`, `slipstream-server`, `vaydns` have no
  stable official static-binary URL we can pin: put the binary on `PATH` /
  in `$ACH_HOME/bin`, or set `ACH_HELPER_URL_<NAME>`. Psiphon is pinned to
  an exact upstream commit + SHA-256 (linux x86_64 only) and
  wireproxy-awg to v1.0.18 + published SHA-256s.
- OpenVPN outbound: config is written and the process is started, but
  OpenVPN normally needs TUN + root/CAP_NET_ADMIN and exposes no SOCKS proxy
  itself; in a no-root sandbox expect it to exit (the log tail is returned).
  `extra.openvpn_args` is appended for admins with a userspace setup.
- Psiphon: full public-client bootstrap config is generated (SOCKS port,
  `EgressRegion` from `region`, per-instance data dir);
  `extra.propagation_channel_id` / `extra.sponsor_id` override the
  public defaults. Tor exit country: `region`/`extra.country` (2-letter)
  → `ExitNodes` + `StrictNodes`.
- Idle sleep is a check function (`helpers::check_idle`), not a daemon,
  and never sleeps an attached helper. Attached helpers auto-start on
  sync/mutation/serve; `outbounds test` wakes a stopped helper itself.
- WireGuard outbound test uses sing-box clash_api delay (per-profile when
  profile tags exist); it reports delay, not an exit IP.
- Self-update and update check are zero-setup (default install.sh +
  latest release asset; `ACH_INSTALL_URL`/`ACH_RELEASE_URL`/
  `ACH_VERSION_URL`/`ACH_LATEST_VERSION` override). Concurrent updates
  are refused. The release workflow (`.github/workflows/release.yml`)
  publishes `acheron-linux-x86_64` to `v<Cargo.toml version>` on push to
  main / `v*` tags.
- MTProto: one shared fake-TLS secret per inbound (no per-user accounts);
  `tg_link`/`mtproto_secret` are in inbound list/get (SSH-trusted).
  Upstream mtg publishes no checksum file, so its download warns by name
  unless `ACH_SHA256_MTG` is pinned.
- DNS tunnel key generation is implemented for dnstt (`-gen-key`);
  slipstream/vaydns use their server defaults (check their logs/docs for
  client parameters).
- Traffic counting (0.3.2) polls clash_api `/connections` every 250ms in
  `serve`, attributing by the single-`auth_user` route rule; short-lived
  connections between polls undercount and MTProto is not counted
  (v2ray_api is absent from the pinned sing-box build). See
  docs/api.md Traffic.

## Docs

- [docs/api.md](docs/api.md) — full CLI + HTTP API reference for panel
  integration, DNS NS delegation, cloudflared, error format.

License: GPL-3.0-or-later.
