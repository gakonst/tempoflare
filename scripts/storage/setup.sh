#!/bin/sh
# Prepares a host for the storage scorecard (docs/ARCHITECTURE.md, "Storage
# scorecard"): the binaries and the datasets under $SD (default /data/storage).
#   scripts/storage/setup.sh bin                 the binaries
#   scripts/storage/setup.sh bloat1g             1 GiB state-bloat dataset
#   SIZE_MIB=102400 scripts/storage/setup.sh bloat100g   (ask before: ~100 GB dump, ~1 TB of writes)
#   K=2000 scripts/storage/setup.sh mainnet      mainnet at tempo's newest snapshot
# (from the repository root; x86-64 Linux; root or sudo).
# Binaries ($SD/bin; a binary already there is kept, so a build made
# elsewhere can be copied in):
#   tempo-reth   tempo's release $TEMPO_VERSION (default 1.19.0)
#   tempo-xtask  built from tempo's tag at the same version (cargo)
#   tempo-zempo  zempo ReleaseSafe from $ZEMPO_SRC (a tempoxyz/zempo checkout;
#                private: build it where gh is signed in and copy it here)
#   legacy-import  zempo's tools/legacy-import (the mainnet dataset)
#   node_follow / node_snapconv  STATE_FILES=full scripts/node-follow/build.sh
#                (tempolang's current path) at this checkout
#   nu, uv       txgen's pipeline (load.sh, buildbench.sh; lib.sh SB_NU_MIN):
#                nu $NU_VERSION (default 0.117.0) from the nushell release
#                when the nu on PATH (with $SD/bin first) is missing or older
#                than 0.117.0, and uv from astral's installer when missing
# Datasets ($SD/<name>/, with a counts file of shell assignments:
# ACCOUNTS SLOTS ENTRIES DUMP_BYTES STATE_BYTES BLOCK):
#   bloat<N>   tempo-xtask generate-localnet (zempo tools/e2e/run.sh's: two
#              validators 127.0.0.2:8000,127.0.0.3:8100, seed 42, 4 accounts)
#              -> genesis.json; generate-state-bloat --size $SIZE_MIB (default
#              1024) --token 0..3 --balance $BLOAT_BALANCE (each holder's
#              balance of each token, default 1,000,000) -> state_bloat.bin.
#              ACCOUNTS/SLOTS count the genesis alloc plus one slot per dump
#              entry. bloat10gf (docs/REAL_STATE.md): SIZE_MIB=10240
#              BLOAT_BALANCE=16777215, the 10 GiB dump with every balance
#              still 3 bytes but 16.8x larger, so the load's senders never
#              run out of fee token. SIGNABLE (default 10,000, the tool's):
#              its --signable-count, the holders derived as txgen's mnemonic
#              accounts (signable senders; the rest, keyless, are load.sh's
#              WORKLOAD=cold recipients), kept in counts as SIGNABLE; give a
#              dataset made with another a name of its own (bloat10gfs).
#   mainnet    scripts/node-replay/tempo-snap.sh KEEP=1: tempo's newest
#              snapshot (block B) as a reth datadir (reth/) and the tempolang
#              snapshot of B (snap.bin); zempo's legacy-import of it (zempo/);
#              blocks B+1..B+K (blocks.txt: fetch.sh lines; blocks.rlp: raw;
#              block1.txt: B+1 alone; gas: their gas used). ACCOUNTS/SLOTS are
#              the HashedAccounts/HashedStorages entries, STATE_BYTES the
#              state tables' size (tempo db stats).
set -eu
cd "$(dirname "$0")/../.."
. scripts/storage/lib.sh; . scripts/storage/impl.sh
TV=${TEMPO_VERSION:-1.19.0}
NU_VERSION=${NU_VERSION:-0.117.0}
what=${1:-}
[ -d "$SD" ] || $SB_SUDO mkdir -p "$SD"
[ -w "$SD" ] || $SB_SUDO chown "$(id -u):$(id -g)" "$SD"
mkdir -p "$SD/bin" "$SD/logs" "$SD/src"
log() { echo "storage setup: $*" >&2; }

xtask() {
  [ -x "$SD/bin/tempo-xtask" ] && return
  command -v cargo > /dev/null || sb_die "setup: no cargo for tempo-xtask (or copy one into $SD/bin)"
  [ -d "$SD/src/tempo" ] || git clone -q --depth 1 --branch "tempo/v$TV" https://github.com/tempoxyz/tempo "$SD/src/tempo"
  log "building tempo-xtask v$TV"
  (cd "$SD/src/tempo" && CARGO_TARGET_DIR=$SD/target cargo build --locked -q -p tempo-xtask --release)
  cp "$SD/target/release/tempo-xtask" "$SD/bin/"
}

bins() {
  if [ ! -x "$SD/bin/tempo-reth" ]; then
    curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz" | tar xz -C "$SD/bin"
    mv "$SD/bin/tempo-v$TV-x86_64-unknown-linux-gnu" "$SD/bin/tempo-reth"
  fi
  xtask
  if [ ! -x "$SD/bin/tempo-zempo" ]; then
    [ -n "${ZEMPO_SRC:-}" ] || sb_die "setup: no $SD/bin/tempo-zempo: set ZEMPO_SRC to a tempoxyz/zempo checkout or copy the binary in"
    (cd "$ZEMPO_SRC" && { [ -x zig/zig ] || sh zig/download.sh; } && ./zig/zig build tempo -Doptimize=ReleaseSafe)
    cp "$ZEMPO_SRC/zig-out/bin/tempo" "$SD/bin/tempo-zempo"
  fi
  if [ ! -x "$SD/bin/legacy-import" ] && [ -n "${ZEMPO_SRC:-}" ]; then
    (cd "$ZEMPO_SRC/tools/legacy-import" && ../../zig/zig build -Doptimize=ReleaseSafe)
    cp "$ZEMPO_SRC/tools/legacy-import/zig-out/bin/legacy-import" "$SD/bin/"
  fi
  # txgen's pipeline: nu >= SB_NU_MIN and uv, into $SD/bin (first on PATH
  # in load.sh and buildbench.sh)
  PATH=$SD/bin:$PATH; export PATH
  if ! sb_nu_ok; then
    sb_vge "$NU_VERSION" "$SB_NU_MIN" || sb_die "setup: NU_VERSION=$NU_VERSION is older than $SB_NU_MIN"
    log "installing nu $NU_VERSION into $SD/bin (found: $(nu --version 2> /dev/null || echo none))"
    t=$(mktemp -d); a=nu-$NU_VERSION-x86_64-unknown-linux-gnu
    curl -sfL "https://github.com/nushell/nushell/releases/download/$NU_VERSION/$a.tar.gz" | tar -xz -C "$t" ||
      { rm -rf "$t"; sb_die "setup: nu $NU_VERSION download failed"; }
    cp "$t/$a/nu" "$SD/bin/nu"; rm -rf "$t"
    sb_nu_ok || sb_die "setup: nu in $SD/bin is $(nu --version 2> /dev/null), want at least $SB_NU_MIN"
  fi
  if ! command -v uv > /dev/null; then
    log "installing uv into $SD/bin"
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$SD/bin" INSTALLER_NO_MODIFY_PATH=1 sh > /dev/null ||
      sb_die "setup: uv install failed"
    command -v uv > /dev/null || sb_die "setup: no uv in $SD/bin after its installer"
  fi
  log "nu $(nu --version), $(uv --version)"
  TLC=$PWD/tests/crypto/tlc.sh
  STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$SD/bin/node_follow" > /dev/null
  STATE_FILES=full DRIVER=src-tl/drivers/node_snapconv.tl sh scripts/node-follow/build.sh "$TLC" "$SD/bin/node_snapconv" > /dev/null
  for b in tempo-reth tempo-zempo; do log "$b: $("$SD/bin/$b" --version 2> /dev/null | head -n 1)"; done
}

# the dump's entries: walk its 40-byte block headers (format.rs)
dump_entries() {
  python3 -I -c '
import sys, struct
n = 0
with open(sys.argv[1], "rb") as f:
    while True:
        h = f.read(40)
        if not h: break
        assert len(h) == 40 and h[:8] == b"TEMPOSB\0", "bad dump header"
        p = struct.unpack(">Q", h[32:40])[0]; n += p; f.seek(64 * p, 1)
print(n)' "$1"
}

bloat() {
  out=$SD/$1; mib=${SIZE_MIB:-1024}; mkdir -p "$out"
  xtask
  if [ ! -f "$out/genesis.json" ]; then
    "$SD/bin/tempo-xtask" generate-localnet -o "$out/localnet" --accounts 4 \
      --validators 127.0.0.2:8000,127.0.0.3:8100 --seed 42 --force > "$SD/logs/localnet-$1.log" 2>&1
    cp "$out/localnet/genesis.json" "$out/genesis.json"
  fi
  if [ ! -f "$out/state_bloat.bin" ]; then
    log "generating a $mib MiB state-bloat dump"
    "$SD/bin/tempo-xtask" generate-state-bloat --size "$mib" --out "$out/state_bloat.bin.tmp" \
      --token 0 --token 1 --token 2 --token 3 --balance "${BLOAT_BALANCE:-1000000}" ${SIGNABLE:+--signable-count "$SIGNABLE"} > "$SD/logs/bloat-$1.log" 2>&1
    mv "$out/state_bloat.bin.tmp" "$out/state_bloat.bin"
  fi
  e=$(dump_entries "$out/state_bloat.bin")
  a=$(jq '.alloc | length' "$out/genesis.json")
  s=$(jq '[.alloc[] | (.storage // {}) | length] | add' "$out/genesis.json")
  b=$(stat -c %s "$out/state_bloat.bin")
  printf 'ACCOUNTS=%s\nSLOTS=%s\nENTRIES=%s\nDUMP_BYTES=%s\nSTATE_BYTES=%s\nBLOCK=0\n' "$a" $((s + e)) "$e" "$b" "$b" > "$out/counts"
  [ -z "${SIGNABLE:-}" ] || echo "SIGNABLE=$SIGNABLE" >> "$out/counts"
  cat "$out/counts" >&2
}

mainnet() {
  out=$SD/mainnet; mkdir -p "$out"; K=${K:-2000}
  if [ ! -f "$out/snap.bin" ]; then
    log "tempo's newest mainnet snapshot -> reth datadir + tempolang snapshot"
    KEEP=1 W=$out/w sh scripts/node-replay/tempo-snap.sh "$SD/bin/tempo-reth" "$SD/bin/node_snapconv" "$out/snap.bin" > "$out/block"
    mv "$out/w/datadir" "$out/reth" 2> /dev/null || mv "$out/w"/* "$out/reth"
  fi
  B=$(cat "$out/block")
  if [ ! -d "$out/zempo" ] && [ -x "$SD/bin/legacy-import" ]; then
    rpc=${RPC:-https://rpc.tempo.xyz}; fwd=
    if [ -n "${HTTPS_PROXY:-${https_proxy:-}}" ]; then
      # zig's HTTP client ignores HTTPS_PROXY: a local forwarder that honours it
      python3 -I - "$rpc" 18599 << 'EOF' &
import sys, urllib.request, http.server
up = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        r = urllib.request.urlopen(urllib.request.Request(up, body, {"content-type": "application/json", "user-agent": "curl/8"}), timeout=120)
        data = r.read(); self.send_response(r.status)
        self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
EOF
      fwd=$!; rpc=http://127.0.0.1:18599; sleep 1
    fi
    # legacy-import only reads the reth datadir
    st=0; "$SD/bin/legacy-import" import --chain mainnet --from "$out/reth" --datadir "$out/zempo" --rpc "$rpc" > "$SD/logs/legacy-import.log" 2>&1 || st=$?
    [ -z "$fwd" ] || kill "$fwd" 2> /dev/null || :
    [ $st = 0 ] || { rm -rf "$out/zempo"; tail -5 "$SD/logs/legacy-import.log" >&2; sb_die "setup: legacy-import failed"; }
  fi
  if [ ! -f "$out/blocks.txt" ]; then
    log "fetching blocks $((B + 1))..$((B + K))"
    sh scripts/node-replay/fetch.sh "${RPC:-https://rpc.tempo.xyz}" $((B + 1)) $((B + K)) > "$out/blocks.txt"
    head -n 1 "$out/blocks.txt" > "$out/block1.txt"
    sed -n 's/^R \(0x\)\{0,1\}//p' "$out/blocks.txt" | python3 -I -c '
import sys
o = sys.stdout.buffer
for l in sys.stdin: o.write(bytes.fromhex(l.strip()))' > "$out/blocks.rlp"
    # the blocks' gas used, from the RPC
    python3 -I - "${RPC:-https://rpc.tempo.xyz}" $((B + 1)) $((B + K)) > "$out/gas" << 'EOF'
import json, sys, urllib.request
url, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
g = 0
for s in range(a, b + 1, 50):
    req = [{"jsonrpc": "2.0", "id": n, "method": "eth_getBlockByNumber", "params": [hex(n), False]} for n in range(s, min(s + 50, b + 1))]
    r = urllib.request.Request(url, json.dumps(req).encode(), {"content-type": "application/json", "user-agent": "curl/8"})
    for x in json.load(urllib.request.urlopen(r, timeout=60)):
        g += int(x["result"]["gasUsed"], 16)
print(g)
EOF
  fi
  st=$("$SD/bin/tempo-reth" db --chain mainnet --datadir "$out/reth" stats 2> /dev/null | awk -F'|' '
    function sz(v,  n, u) { gsub(/ /, "", v); n = v + 0; u = v; sub(/^[0-9.]+/, "", u)
      return n * (u == "KiB" ? 1024 : u == "MiB" ? 1048576 : u == "GiB" ? 1073741824 : 1) }
    { t = $2; gsub(/ /, "", t); e = $3; gsub(/[ ,]/, "", e) }
    t == "HashedAccounts" { a = e } t == "HashedStorages" { s = e }
    t ~ /^(HashedAccounts|HashedStorages|AccountsTrie|StoragesTrie|PlainAccountState|PlainStorageState|Bytecodes)$/ { b += sz($(NF - 1)) }
    END { printf "ACCOUNTS=%d\nSLOTS=%d\nSTATE_BYTES=%d\n", a, s, b }')
  printf '%s\nENTRIES=\nDUMP_BYTES=\nBLOCK=%s\n' "$st" "$B" > "$out/counts"
  cat "$out/counts" >&2
}

case $what in
bin) bins ;;
bloat*) bloat "$what" ;;
mainnet) mainnet ;;
*) sb_die "usage: scripts/storage/setup.sh bin|bloat1g|bloat<N>|mainnet" ;;
esac
