# The implementations the storage scorecard compares (sourced by
# scripts/storage/*.sh), behind one tempo-compatible command line:
#   reth       Rust tempo (tempoxyz/tempo), $RETH_BIN
#   zempo      tempoxyz/zempo, $ZEMPO_BIN
#   tempolang  through the tempo-compatible front $TL_FRONT
#              (scripts/harness/tempo) once it exists; until then its current
#              path: whole-state snapshots (src-tl/node/snap.tl, $D/storage/
#              <dataset>/snap.bin) loaded into memory by $TL_FOLLOW
#              (STATE_FILES=full scripts/node-follow/build.sh). A dataset the
#              current path cannot load (a state-bloat dump: no TEMPOSB loader
#              before the front) is reported as supported=0, not skipped.
# Datasets ($D/storage/<dataset>/, scripts/storage/setup.sh):
#   bloat1g    tempo-xtask generate-localnet genesis.json + generate-state-bloat
#              --size 1024 over tokens 0..3 (zempo tools/e2e/run.sh's dump)
#   mainnet    tempo's newest mainnet snapshot: the reth datadir (reth/), the
#              tempolang snapshot of the same block (snap.bin,
#              scripts/node-replay/tempo-snap.sh) and K blocks after it
#              (blocks.txt, scripts/node-replay/fetch.sh lines)

D=${D:-/data}
SD=${SD:-$D/storage}

impl_bin() {
  case $1 in
  reth) echo "${RETH_BIN:-$SD/bin/tempo-reth}" ;;
  zempo) echo "${ZEMPO_BIN:-$SD/bin/tempo-zempo}" ;;
  tempolang) echo "${TL_FRONT:-}" ;;
  *) sb_die "unknown impl $1 (reth|zempo|tempolang)" ;;
  esac
}
# 1 when the impl runs the tempo command line (init, init-from-binary-dump, node)
impl_cli() { [ "$1" != tempolang ] || [ -n "${TL_FRONT:-}" ]; }
impl_chain() { # dataset -> --chain argument
  case $1 in mainnet) echo mainnet ;; *) echo "$SD/$1/genesis.json" ;; esac
}
# impl dataset; run.sh's SB_LABEL (tempolang@disk3-main) gives each labelled
# build its own datadir, so a later label's import cannot replace an earlier one's
impl_datadir() { echo "$SD/dd/${SB_LABEL:-$1}-$2"; }
# dataset log -> the one-validator devnet a lone validator runs on (made once
# per dataset, unmeasured): $SD/<dataset>/node-devnet/genesis.json and the
# plain consensus keys in its 127.0.0.1:8000/ (generate-localnet's are
# age-encrypted), on the dataset's chain id (the dump's accounts sign for it);
# startup.sh and load.sh regenesis a datadir onto it
impl_lone_devnet() {
  _nd=$SD/$1/node-devnet; _k=$_nd/127.0.0.1:8000
  if [ ! -f "$_k/signing.key" ]; then
    rm -rf "$_nd"
    "$SD/bin/tempo-xtask" generate-devnet --output "$_nd" --force --image-tag x \
      --genesis-url file:///opt/tempo/config/genesis.json --chain-id "$(jq -r .config.chainId "$SD/$1/genesis.json")" \
      --gas-limit 5000000000 \
      --general-gas-limit 1500000000 --epoch-length 302400 --accounts 20 \
      --validators 127.0.0.1:8000 --seed 1 > "$2.devnet" 2>&1 || sb_die "generate-devnet failed ($2.devnet)"
    mkdir -p "$_k"
    for _f in signing_key signing_share; do
      jq -r ".consensus_on_disk_$_f" "$_nd/127.0.0.1:8000.json" | tr -d '\n' > "$_k/$(echo $_f | tr _ .)"
    done
  fi
  echo "$_nd"
}
# why an impl cannot run its node on a dataset, or nothing: zempo's node is a
# certified follower of the built-in chains only (it refuses a genesis file)
impl_node_unsupported() {
  case $1:$2 in zempo:bloat*) echo "zempo node follows mainnet/moderato/testnet only" ;; esac
}
