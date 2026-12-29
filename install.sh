#!/bin/sh
# Acheron installer — no root, no systemd.
#
#   curl -fsSL <install.sh URL> | sh
#   ACH_PORT=12080 ACH_HOST=127.0.0.1 ACH_SANDBOX=1 sh install.sh
#
# Environment:
#   ACH_HOME        state dir (default ~/.acheron) — preserved across updates
#   ACH_PORT        panel API port (default 12080)
#   ACH_HOST        panel API bind host (default 127.0.0.1; keep loopback in
#                   sandboxes and reach it via SSH -L or a tunnel)
#   ACH_SANDBOX     1 = sandbox mode (recorded in etc/install.env; loopback
#                   defaults, no privileged ports expected)
#   ACH_SRC         source checkout dir; setting it (or ACH_FROM_SOURCE=1)
#                   builds from source instead of downloading the release
#   ACH_RELEASE_URL release asset URL (raw binary, .tar.gz or .zip containing
#                   `acheron`, or a local file path / file:// URL).
#                   Default: latest GitHub release asset (zero setup —
#                   bare sandbox `curl | sh` needs no git/cargo).
#   ACH_INSTALL_URL install.sh URL (default: raw main install.sh)
#   ACH_RELEASE_SHA256  optional sha256 of the release asset; verified if set
#   ACH_FORCE_UPDATE 1 = reinstall even if asset version <= current
#   ACH_NO_START    1 = install only, do not (re)start the panel API
#   ACH_BOOTSTRAP   1 = after start, run `acheron api bootstrap`
#                   (WS+Reality+user+direct, auto ports; set
#                   ACH_PUBLIC_HOST and ACH_BOOTSTRAP_MTPROTO=1 too)
#
# The downloaded binary's --version is verified before the swap and the
# running version after; an asset that is not newer is reported honestly
# as not-updated (exit 0, nothing swapped) unless ACH_FORCE_UPDATE=1.
# Concurrent installs are refused via a lock dir. State (state.json,
# certs, helper binaries, logs) is never overwritten; saved
# etc/install.env supplies ACH_PORT/ACH_HOST/ACH_SANDBOX defaults on
# update when the environment does not set them.

set -eu

ACH_HOME="${ACH_HOME:-$HOME/.acheron}"
ACH_INSTALL_URL="${ACH_INSTALL_URL:-https://raw.githubusercontent.com/Void-II/acheron-/main/install.sh}"
ACH_RELEASE_URL="${ACH_RELEASE_URL:-https://github.com/Void-II/acheron-/releases/latest/download/acheron-linux-x86_64}"
ACH_FORCE_UPDATE="${ACH_FORCE_UPDATE:-0}"
# Saved install settings supply defaults on update (env wins).
saved_val() {
  [ -f "$ACH_HOME/etc/install.env" ] || return 0
  grep "^$1=" "$ACH_HOME/etc/install.env" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d "'\""
}
[ -n "${ACH_PORT:-}" ] || ACH_PORT=$(saved_val ACH_PORT)
[ -n "${ACH_HOST:-}" ] || ACH_HOST=$(saved_val ACH_HOST)
[ -n "${ACH_SANDBOX:-}" ] || ACH_SANDBOX=$(saved_val ACH_SANDBOX)
ACH_PORT="${ACH_PORT:-12080}"
ACH_HOST="${ACH_HOST:-127.0.0.1}"
ACH_SANDBOX="${ACH_SANDBOX:-0}"
ACH_NO_START="${ACH_NO_START:-0}"
BIN_DIR="$ACH_HOME/bin"
BIN="$BIN_DIR/acheron"

log() { printf '%s\n' "acheron-install: $*"; }
die() { printf '%s\n' "acheron-install: ERROR: $*" >&2; exit 1; }

case "$ACH_PORT" in
  ''|*[!0-9]*) die "ACH_PORT must be a number, got '$ACH_PORT'" ;;
esac
if [ "$ACH_PORT" -lt 1 ] || [ "$ACH_PORT" -gt 65535 ]; then
  die "ACH_PORT out of range: $ACH_PORT"
fi
if [ "$ACH_PORT" -lt 1024 ] && [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
  log "warning: port $ACH_PORT is privileged and you are not root; bind will likely fail"
fi

mkdir -p "$BIN_DIR" "$ACH_HOME/etc/certs" "$ACH_HOME/logs" "$ACH_HOME/run"

# Refuse concurrent installs/updates.
LOCK_DIR="$ACH_HOME/run/install.lock.d"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  LOCK_PID=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
  case "$LOCK_PID" in
    ''|*[!0-9]*) rm -rf "$LOCK_DIR"; mkdir "$LOCK_DIR" || die "cannot take install lock" ;;
    *)
      if kill -0 "$LOCK_PID" 2>/dev/null; then
        die "another install/update is already running (pid $LOCK_PID); watch $ACH_HOME/logs/update.log"
      fi
      rm -rf "$LOCK_DIR"; mkdir "$LOCK_DIR" || die "cannot take install lock"
      ;;
  esac
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid"

# Preserve existing state: only create services.conf if absent.
if [ ! -f "$ACH_HOME/services.conf" ]; then
  cat > "$ACH_HOME/services.conf" <<EOF
# Acheron services (managed by acheron; edit with care)
ACH_HOME=$ACH_HOME
ACH_PORT=$ACH_PORT
ACH_HOST=$ACH_HOST
ACH_SANDBOX=$ACH_SANDBOX
EOF
fi
cat > "$ACH_HOME/etc/install.env" <<EOF
ACH_HOME=$ACH_HOME
ACH_PORT=$ACH_PORT
ACH_HOST=$ACH_HOST
ACH_SANDBOX=$ACH_SANDBOX
EOF
# Keep a copy of the installer for self-update (services.rs) when run from a file.
case "$0" in
  */install.sh|install.sh)
    if [ -f "$0" ]; then cp "$0" "$ACH_HOME/install.sh" 2>/dev/null || true; fi
    ;;
esac

TMP_BIN="$BIN_DIR/.acheron.new.$$"
cleanup() { rm -f "$TMP_BIN"; rm -rf "$LOCK_DIR"; }
trap cleanup EXIT INT TERM

bin_version() {
  # "acheron X.Y.Z" -> X.Y.Z (empty if the binary does not answer)
  "$1" --version 2>/dev/null | awk '{print $2}' | head -n 1
}
ver_gt() {
  # ver_gt A B: true if A > B (numeric dotted compare, v prefix tolerated)
  a=$(printf '%s' "$1" | sed 's/^v//'); b=$(printf '%s' "$2" | sed 's/^v//')
  [ "$a" != "$b" ] && [ "$(printf '%s\n%s\n' "$a" "$b" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$a" ]
}

find_source() {
  if [ -n "${ACH_SRC:-}" ] && [ -f "$ACH_SRC/Cargo.toml" ]; then
    printf '%s' "$ACH_SRC"; return 0
  fi
  case "$0" in
    */*)
      d=$(dirname "$0")
      if [ -f "$d/Cargo.toml" ]; then printf '%s' "$d"; return 0; fi
      ;;
  esac
  if [ -f "./Cargo.toml" ] && grep -q 'name = "acheron"' ./Cargo.toml 2>/dev/null; then
    printf '%s' "."; return 0
  fi
  return 1
}

built=0
SRC_DIR=$(find_source || true)
WANT_SOURCE=0
if [ -n "${ACH_SRC:-}" ] || [ "${ACH_FROM_SOURCE:-0}" = "1" ]; then WANT_SOURCE=1; fi
if [ "$WANT_SOURCE" = "1" ] && [ -n "$SRC_DIR" ] && command -v cargo >/dev/null 2>&1; then
  log "building from source in $SRC_DIR (cargo)"
  ( cd "$SRC_DIR" && cargo build --release ) || die "cargo build failed in $SRC_DIR"
  if [ -f "$SRC_DIR/target/release/acheron" ]; then
    cp "$SRC_DIR/target/release/acheron" "$TMP_BIN"
    built=1
  else
    die "cargo build finished but $SRC_DIR/target/release/acheron is missing"
  fi
elif [ -n "${ACH_RELEASE_URL:-}" ]; then
  DL="$BIN_DIR/.acheron.download.$$"
  case "$ACH_RELEASE_URL" in
    file://*)
      cp "${ACH_RELEASE_URL#file://}" "$DL" || { rm -f "$DL"; die "cannot read local release file: $ACH_RELEASE_URL"; }
      log "using local release file: $ACH_RELEASE_URL"
      ;;
    /*|./*|../*)
      if [ -f "$ACH_RELEASE_URL" ]; then
        cp "$ACH_RELEASE_URL" "$DL" || { rm -f "$DL"; die "cannot read local release file: $ACH_RELEASE_URL"; }
        log "using local release file: $ACH_RELEASE_URL"
      else
        die "local release file not found: $ACH_RELEASE_URL"
      fi
      ;;
    *)
      command -v curl >/dev/null 2>&1 || die "curl is required to download ACH_RELEASE_URL"
      log "downloading release asset: $ACH_RELEASE_URL"
      if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 600 -o "$DL" "$ACH_RELEASE_URL"; then
        rm -f "$DL"
        if [ -n "$SRC_DIR" ] && command -v cargo >/dev/null 2>&1; then
          log "download failed; falling back to source build in $SRC_DIR"
          ( cd "$SRC_DIR" && cargo build --release ) || die "cargo build failed in $SRC_DIR"
          cp "$SRC_DIR/target/release/acheron" "$TMP_BIN" || die "built binary missing"
          built=1
        else
          die "download failed: $ACH_RELEASE_URL (no release published yet, or no network)"
        fi
      fi
      ;;
  esac
  if [ "$built" != "1" ]; then
  if [ -n "${ACH_RELEASE_SHA256:-}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      GOT=$(sha256sum "$DL" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
      GOT=$(shasum -a 256 "$DL" | awk '{print $1}')
    else
      rm -f "$DL"; die "ACH_RELEASE_SHA256 set but no sha256sum/shasum available to verify"
    fi
    if [ "$GOT" != "$ACH_RELEASE_SHA256" ]; then
      rm -f "$DL"
      die "sha256 mismatch: expected $ACH_RELEASE_SHA256, got $GOT — refusing to install"
    fi
    log "sha256 verified"
  else
    log "warning: ACH_RELEASE_SHA256 not set; release asset is NOT checksum-verified"
  fi
  case "$ACH_RELEASE_URL" in
    *.tar.gz|*.tgz)
      STAGE="$BIN_DIR/.acheron-extract.$$"
      mkdir -p "$STAGE"
      tar -xzf "$DL" -C "$STAGE" || { rm -rf "$STAGE" "$DL"; die "tar extraction failed"; }
      FOUND=$(find "$STAGE" -type f -name acheron | head -n 1)
      [ -n "$FOUND" ] || { rm -rf "$STAGE" "$DL"; die "release tarball contains no 'acheron' binary"; }
      cp "$FOUND" "$TMP_BIN"
      rm -rf "$STAGE" "$DL"
      ;;
    *.zip)
      # Bare sandboxes have no unzip: fall back to python3 zipfile.
      STAGE="$BIN_DIR/.acheron-extract.$$"
      mkdir -p "$STAGE"
      if command -v unzip >/dev/null 2>&1; then
        unzip -o -q "$DL" -d "$STAGE" || { rm -rf "$STAGE" "$DL"; die "unzip extraction failed"; }
      elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$DL" "$STAGE" \
          || { rm -rf "$STAGE" "$DL"; die "python3 zip extraction failed"; }
      else
        rm -rf "$STAGE" "$DL"; die "zip release asset needs unzip or python3 (default asset is a raw binary and needs neither)"
      fi
      FOUND=$(find "$STAGE" -type f -name acheron | head -n 1)
      [ -n "$FOUND" ] || { rm -rf "$STAGE" "$DL"; die "release zip contains no 'acheron' binary"; }
      cp "$FOUND" "$TMP_BIN"
      rm -rf "$STAGE" "$DL"
      ;;
    *)
      cp "$DL" "$TMP_BIN"
      rm -f "$DL"
      ;;
  esac
  built=1
  fi
else
  if [ -n "$SRC_DIR" ]; then
    die "source found in $SRC_DIR but cargo is not installed. Install Rust (https://rustup.rs) or set ACH_RELEASE_URL to a release asset."
  fi
  die "nothing to install from: ACH_RELEASE_URL is empty and no source build requested. Set ACH_RELEASE_URL=<asset URL> or ACH_FROM_SOURCE=1 with a source checkout + cargo."
fi

[ "$built" = "1" ] || die "internal error: no binary produced"
chmod +x "$TMP_BIN"
NEW_VERSION=$(bin_version "$TMP_BIN")
[ -n "$NEW_VERSION" ] || die "downloaded/built binary does not answer --version; refusing to swap (current install untouched)"
CURRENT_VERSION=""
if [ -x "$BIN" ]; then CURRENT_VERSION=$(bin_version "$BIN"); fi
log "asset version $NEW_VERSION (current: ${CURRENT_VERSION:-none})"
if [ -n "$CURRENT_VERSION" ] && ! ver_gt "$NEW_VERSION" "$CURRENT_VERSION"; then
  if [ "$ACH_FORCE_UPDATE" = "1" ]; then
    log "ACH_FORCE_UPDATE=1: reinstalling $NEW_VERSION over $CURRENT_VERSION"
  else
    log "not updated: asset version $NEW_VERSION is not newer than current $CURRENT_VERSION; nothing swapped (set ACH_FORCE_UPDATE=1 to reinstall)"
    exit 0
  fi
fi

# Stop the old panel API (pidfile only — never pkill by name) before swapping.
PIDFILE="$ACH_HOME/run/panel-api.pid"
if [ -f "$PIDFILE" ]; then
  OLD_PID=$(cat "$PIDFILE" 2>/dev/null || true)
  case "$OLD_PID" in
    ''|*[!0-9]*) : ;;
    *)
      if kill -0 "$OLD_PID" 2>/dev/null; then
        log "stopping old panel-api (pid $OLD_PID)"
        kill "$OLD_PID" 2>/dev/null || true
        i=0
        while kill -0 "$OLD_PID" 2>/dev/null && [ "$i" -lt 50 ]; do
          sleep 0.1 2>/dev/null || sleep 1
          i=$((i + 1))
        done
        kill -9 "$OLD_PID" 2>/dev/null || true
      fi
      ;;
  esac
  rm -f "$PIDFILE"
fi

if [ -f "$BIN" ]; then cp "$BIN" "$BIN_DIR/.acheron.prev" 2>/dev/null || true; fi
mv "$TMP_BIN" "$BIN"
RUNNING_VERSION=$(bin_version "$BIN")
if [ "$RUNNING_VERSION" != "$NEW_VERSION" ]; then
  if [ -f "$BIN_DIR/.acheron.prev" ]; then
    mv "$BIN_DIR/.acheron.prev" "$BIN"
    die "installed binary reports version '${RUNNING_VERSION:-none}', expected $NEW_VERSION; rolled back to previous binary"
  fi
  die "installed binary reports version '${RUNNING_VERSION:-none}', expected $NEW_VERSION"
fi
rm -f "$BIN_DIR/.acheron.prev"
log "installed $BIN (version $RUNNING_VERSION verified)"

if [ "$ACH_NO_START" = "1" ]; then
  log "ACH_NO_START=1: not starting. Start with: ACH_HOME=$ACH_HOME $BIN serve --port $ACH_PORT"
  exit 0
fi
# Keep a local installer copy for reference when fetched via curl|sh.
if [ ! -f "$ACH_HOME/install.sh" ] && command -v curl >/dev/null 2>&1; then
  curl -fsSL --max-time 30 -o "$ACH_HOME/install.sh" "$ACH_INSTALL_URL" 2>/dev/null || rm -f "$ACH_HOME/install.sh"
fi

case "$(uname -m 2>/dev/null || echo unknown)" in
  x86_64|amd64|aarch64|arm64) : ;;
  *) log "warning: untested architecture $(uname -m 2>/dev/null); release asset may not run" ;;
esac
log "starting panel API on $ACH_HOST:$ACH_PORT (state: $ACH_HOME)"
ACH_HOME="$ACH_HOME" ACH_PORT="$ACH_PORT" ACH_HOST="$ACH_HOST" ACH_SANDBOX="$ACH_SANDBOX" \
  nohup "$BIN" serve --port "$ACH_PORT" >> "$ACH_HOME/logs/panel-api.log" 2>&1 &
NEW_PID=$!
printf '%s\n' "$NEW_PID" > "$PIDFILE"

# Health check (best effort; report honestly either way).
ok=0
i=0
while [ "$i" -lt 30 ]; do
  if ! kill -0 "$NEW_PID" 2>/dev/null; then
    break
  fi
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS --max-time 2 "http://127.0.0.1:$ACH_PORT/health" >/dev/null 2>&1; then
      ok=1; break
    fi
  else
    ok=1; break
  fi
  sleep 0.3 2>/dev/null || sleep 1
  i=$((i + 1))
done

if [ "$ok" = "1" ] && kill -0 "$NEW_PID" 2>/dev/null; then
  log "panel API running (pid $NEW_PID) — http://$ACH_HOST:$ACH_PORT/health"
  if [ "${ACH_BOOTSTRAP:-0}" = "1" ]; then
    log "ACH_BOOTSTRAP=1: running default setup (WS+Reality+user+direct, auto ports)"
    BOOT_ARGS=""
    [ -n "${ACH_PUBLIC_HOST:-}" ] && BOOT_ARGS="$BOOT_ARGS --host $ACH_PUBLIC_HOST"
    [ "${ACH_BOOTSTRAP_MTPROTO:-0}" = "1" ] && BOOT_ARGS="$BOOT_ARGS --mtproto"
    # shellcheck disable=SC2086
    ACH_HOME="$ACH_HOME" "$BIN" api bootstrap $BOOT_ARGS || log "warning: bootstrap reported errors (see output above); panel API is up"
  fi
  log "next: $BIN api status   (API token is printed in logs/panel-api.log on first serve)"
else
  log "WARNING: panel API did not become healthy; last log lines:"
  tail -n 20 "$ACH_HOME/logs/panel-api.log" 2>/dev/null || true
  die "panel API failed to start (binary is installed at $BIN; state preserved in $ACH_HOME)"
fi
