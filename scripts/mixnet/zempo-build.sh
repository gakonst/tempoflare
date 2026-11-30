#!/bin/sh
# Fetches and builds zempo (tempoxyz/zempo, a Tempo node in Zig) OUTSIDE the
# tempolang tree, with the Zig toolchain zempo pins (0.16.0, sha256-checked)
# installed under $ZIG_HOME. Idempotent: an existing clone, toolchain and
# zig-out are reused; zig's cache makes a rebuild a no-op. Prints the two
# binary paths on stdout, one per line:
#   <ZEMPO_DIR>/zig-out/bin/tempo       the node (tempo node ...: validator
#                                       on a genesis file)
#   <ZEMPO_DIR>/zig-out/bin/zempo-dev   dev tools (devnet-follow: certified
#                                       follower of a genesis-file chain)
# Everything else goes to stderr.
#
# usage: scripts/mixnet/zempo-build.sh
# env:
#   ZEMPO_DIR   clone location            (default ~/zempo)
#   ZEMPO_REV   commit to build           (default the one this harness was
#               validated with; HEAD keeps whatever is checked out)
#   ZIG_HOME    toolchain parent dir      (default ~/opt)
#   ZEMPO_JOBS  zig build -j              (default 2)
#   ZEMPO_OPT   -Doptimize                (default ReleaseSafe: LLVM; 179 s on a
#               12-core idle box, far longer on a loaded shared Hand)
#   ZEMPO_TARGET -Dtarget                 (default native; x86_64-linux-musl is
#               zempo's release build: static, x86-64-v3 + AES-NI/PCLMUL/ADX,
#               runs on any such host, so it can be built on a boxctl box and
#               copied here)
#   GH_TOKEN or PYRAMID_GITHUB_READ_TOKEN_TEMPOXYZ: read token for the private
#               repo, passed to git only as an http extraheader through
#               GIT_CONFIG_* env (never in argv, the URL or .git/config)
set -eu
ZEMPO_DIR=${ZEMPO_DIR:-$HOME/zempo}
ZEMPO_REV=${ZEMPO_REV:-f79f9d4125ab63980fb329582fed9cb604014fb5}
ZIG_HOME=${ZIG_HOME:-$HOME/opt}
ZEMPO_JOBS=${ZEMPO_JOBS:-2}
ZEMPO_OPT=${ZEMPO_OPT:-ReleaseSafe}
ZEMPO_TARGET=${ZEMPO_TARGET:-}
ZIG_VER=0.16.0
ZIG_SHA=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
ZIG_DIR=$ZIG_HOME/zig-x86_64-linux-$ZIG_VER
ZIG=$ZIG_DIR/zig
URL=https://github.com/tempoxyz/zempo.git

log() { printf 'zempo-build: %s\n' "$*" >&2; }

git_auth() {
  tok=${GH_TOKEN:-${PYRAMID_GITHUB_READ_TOKEN_TEMPOXYZ:-}}
  if [ -n "$tok" ]; then
    b64=$(printf 'x-access-token:%s' "$tok" | base64 | tr -d '\n')
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
      GIT_CONFIG_VALUE_0="Authorization: Basic $b64" git "$@"
  else
    git "$@"
  fi
}

# 1. source
if [ ! -d "$ZEMPO_DIR/.git" ]; then
  log "cloning $URL into $ZEMPO_DIR"
  git_auth clone -q "$URL" "$ZEMPO_DIR" >&2
fi
if [ "$ZEMPO_REV" != HEAD ]; then
  if ! git -C "$ZEMPO_DIR" cat-file -e "$ZEMPO_REV^{commit}" 2> /dev/null; then
    log "fetching $ZEMPO_REV"
    git_auth -C "$ZEMPO_DIR" fetch -q origin >&2
  fi
  [ "$(git -C "$ZEMPO_DIR" rev-parse HEAD)" = "$(git -C "$ZEMPO_DIR" rev-parse "$ZEMPO_REV^{commit}")" ] ||
    git -C "$ZEMPO_DIR" checkout -q --detach "$ZEMPO_REV" >&2
fi
log "source $(git -C "$ZEMPO_DIR" rev-parse --short HEAD)"

# 2. toolchain (zempo's zig/download.sh pin, installed under $ZIG_HOME)
if [ "$("$ZIG" version 2> /dev/null || true)" != "$ZIG_VER" ]; then
  mkdir -p "$ZIG_HOME"
  tb=$ZIG_HOME/zig-x86_64-linux-$ZIG_VER.tar.xz
  log "downloading zig $ZIG_VER"
  curl -fsSL -o "$tb" "https://ziglang.org/download/$ZIG_VER/zig-x86_64-linux-$ZIG_VER.tar.xz"
  printf '%s  %s\n' "$ZIG_SHA" "$tb" | sha256sum -c --status || {
    rm -f "$tb"; log "zig tarball checksum mismatch"; exit 1; }
  tar -xf "$tb" -C "$ZIG_HOME"; rm -f "$tb"
fi
log "zig $("$ZIG" version) at $ZIG"

# 3. build (pure Zig: no C, no libc; native CPU target)
log "building tempo and zempo-dev (-Doptimize=$ZEMPO_OPT -j$ZEMPO_JOBS)"
(cd "$ZEMPO_DIR" && nice -n 15 "$ZIG" build tempo zempo-dev -Doptimize="$ZEMPO_OPT" -j"$ZEMPO_JOBS" \
  ${ZEMPO_TARGET:+-Dtarget="$ZEMPO_TARGET"}) >&2
for b in tempo zempo-dev; do
  [ -x "$ZEMPO_DIR/zig-out/bin/$b" ] || { log "missing zig-out/bin/$b"; exit 1; }
done
log "$("$ZEMPO_DIR/zig-out/bin/tempo" --version 2>&1 | head -1)"
echo "$ZEMPO_DIR/zig-out/bin/tempo"
echo "$ZEMPO_DIR/zig-out/bin/zempo-dev"
