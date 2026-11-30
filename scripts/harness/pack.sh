#!/bin/sh
# Packs scripts/harness into ONE self-contained file for the benchmark
# harness (uploaded as s3://.../tempolang/<sha>/tempo): a bash stub with a
# tar.gz of the front, tl-datadir (with STATE_FILES=disk3, the default, its
# datadir tool, bin/datadir_tool, for Store Format 3 datadirs), genesis.sh/forks.sh and the static
# sx_validator_full ELF appended. On first run the stub unpacks next to
# itself (bin/.tempolang/<id>), or under $HOME/.cache/tempolang or
# $TMPDIR/tempolang-<uid> when that is not writable, and execs the front.
# Needs on the host: bash, coreutils, tar, gzip, jq (all on the harness's
# Ubuntu AMIs; openssl only for consensus show-verification-key).
#
#   sh scripts/harness/pack.sh OUT [VALIDATOR_ELF]
# builds the validator from seed/tlc (scripts/node-devnet/build-validator.sh)
# when no ELF is given (run scripts/bootstrap.sh first), with its syms
# (TL_SYMS=1) next to OUT as OUT.syms; a given ELF's ELF.syms is copied there.
# STATE_FILES: disk3 by default (node/state_disk3.tl, the datadir v2 node),
# or full (the in-memory node, v0 datadirs) or xe (full plus xe's files,
# docs/engine/xe_intake.md; v0 datadirs as full) when set. With an ELF and no
# STATE_FILES, the ELF says: disk3 when it holds node/state_disk3.tl's
# messages, else full.
# STATE_FILES=xe with XE_COLD=disk3: xe over disk3 (docs/engine/state_iface.md
# section 7), built STATE_FILES=xe XE_COLD=disk3 (or the given ELF) and packed
# as a v2 bundle (disk3's datadir tool, bin/DATADIR_V2) marked bin/XE_D3, so
# the front runs it with xe's defaults (scripts/harness/tempo: TL_XE=3
# TL_XE_SRC=0 TL_V3_PF=4 TL_PAR=0 TL_WARM_BUILD=0).
# The stub's third line says what the bundle is:
#   # tempolang-bundle: state_files=S root=r3|mpt_mem elf=SHA256/16
# PIPE_PROPOSE=1 builds the pipelined validator
# (node/pipe.tl; build-validator.sh) and marks the bundle (bin/PIPE), so the
# front runs it with TL_PIPE=1 unless TL_PIPE is set; with an ELF given,
# PIPE_PROPOSE=1 only marks it.
set -eu
OUT=$1; ELF=${2:-}
R=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
B=$W/b; mkdir -p "$B/bin" "$B/node"
if [ -z "${STATE_FILES:-}" ]; then
  STATE_FILES=disk3
  if [ -n "$ELF" ] && ! grep -aq 'state_disk3: no store (the F line) opened' "$ELF"; then STATE_FILES=full; fi
fi
case $STATE_FILES in disk3|full|xe) ;; *) echo "pack.sh: STATE_FILES=$STATE_FILES: disk3, full or xe (disk2 is retired, disk was deleted)" >&2; exit 2;; esac
XE_D3=0
case ${XE_COLD:-} in
  "") ;;
  disk3) [ "$STATE_FILES" = xe ] || { echo "pack.sh: XE_COLD=disk3 needs STATE_FILES=xe" >&2; exit 2; }; XE_D3=1 ;;
  *) echo "pack.sh: XE_COLD=$XE_COLD: disk3 or unset" >&2; exit 2 ;;
esac
export STATE_FILES
if [ -z "$ELF" ]; then
  ELF=$W/sx_validator_full
  (cd "$R" && PIPE_PROPOSE=${PIPE_PROPOSE:-0} TL_SYMS=1 sh scripts/node-devnet/build-validator.sh seed/tlc "$ELF")
fi
# OUT.syms: the validator's syms (its @budget lines), which
# scripts/storage/buildbench.sh hands scripts/engine/budget.py (--syms)
[ ! -f "$ELF.syms" ] || cp "$ELF.syms" "$OUT.syms"
cp "$ELF" "$B/bin/sx_validator_full"
[ "${PIPE_PROPOSE:-0}" != 1 ] || echo 1 > "$B/bin/PIPE"
[ "$XE_D3" != 1 ] || echo 1 > "$B/bin/XE_D3"
# The bundle's root engine (bin/ROOT, and the stub's "tempolang-bundle"
# line with the ELF's hash): r3 when the validator links store/state_r3.tl
# (so TL_FULL_R3=1 takes) or runs disk3 (whose roots are r3's), else
# mpt_mem (roots inline on the validator's thread; TL_FULL_R3 is not read).
# The front refuses TL_FULL_R3=1 on an mpt_mem bundle instead of ignoring
# it, and scripts/engine/xe_box.sh refuses a load whose leader roots inline
# and a verify whose verifier is the producer's build or root engine.
ROOT=mpt_mem
if grep -aq 'state_full: r3 roots, workers ' "$ELF" || [ "$STATE_FILES" = disk3 ] || [ "$XE_D3" = 1 ]; then ROOT=r3; fi
echo "$ROOT" > "$B/bin/ROOT"
ELFSHA=$(sha256sum "$ELF" | cut -c1-16)
# STATE_FILES=disk3: the node opens datadir v2, so the tool is v2's and
# tl-datadir makes v2 datadirs (bin/DATADIR_V2); a full bundle makes v0
# datadirs, which need no tool
if [ "$STATE_FILES" = disk3 ] || [ "$XE_D3" = 1 ]; then
  (cd "$R" && sh scripts/harness/build-datadir.sh "$B/bin/datadir_tool")
  echo 3 > "$B/bin/DATADIR_V2"
  chmod 0755 "$B/bin/datadir_tool"
fi
cp "$R/scripts/harness/tempo" "$R/scripts/harness/tl-datadir" "$B/"
cp "$R/src-tl/node/genesis.sh" "$R/src-tl/node/forks.sh" "$B/node/"
SHA=$(cd "$R" && git rev-parse --short=12 HEAD 2> /dev/null || echo unknown)
DIRTY=$(cd "$R" && git status --porcelain 2> /dev/null | grep -q . && echo "-dirty" || :)
echo "0.1.0-tempolang+$SHA$DIRTY" > "$B/VERSION"
chmod 0755 "$B/tempo" "$B/tl-datadir" "$B/bin/sx_validator_full"
(cd "$B" && tar --owner=0 --group=0 --numeric-owner --mtime=@0 --sort=name -czf "$W/payload.tgz" .)
ID=$(sha256sum "$W/payload.tgz" | cut -c1-16)
# the stub, its payload offset padded to a fixed width so its length is known
stub() {
  cat << EOF
#!/usr/bin/env bash
# tempolang's tempo (scripts/harness, $(cat "$B/VERSION")): a self-extracting
# bundle; payload $ID at byte offset $1.
# tempolang-bundle: state_files=$STATE_FILES root=$ROOT elf=$ELFSHA
set -euo pipefail
id=$ID off=$1
self=\$(readlink -f "\$0")
for base in "\${TL_BUNDLE_DIR:-}" "\$(dirname "\$self")/.tempolang" "\${HOME:-/nonexistent}/.cache/tempolang" "\${TMPDIR:-/tmp}/tempolang-\$(id -u)"; do
  [ -n "\$base" ] || continue
  d=\$base/\$id
  if [ ! -x "\$d/tempo" ]; then
    mkdir -p "\$base" 2> /dev/null || continue
    t=\$(mktemp -d "\$base/.unpack.XXXXXX" 2> /dev/null) || continue
    if ! tail -c +"\$off" "\$self" | tar -xzf - -C "\$t" 2> /dev/null; then rm -rf "\$t"; continue; fi
    chmod 0755 "\$t"
    mv -T "\$t" "\$d" 2> /dev/null || rm -rf "\$t"
  fi
  # a noexec mount: try the next place
  [ -x "\$d/tempo" ] && "\$d/tl-datadir" store-format > /dev/null 2>&1 || continue
  exec -a "\$0" "\$d/tempo" "\$@"
done
echo "tempo: cannot unpack the tempolang bundle anywhere writable and executable" >&2
exit 1
EOF
}
stub 0000000000 > "$W/stub0"
L=$(($(wc -c < "$W/stub0") + 1))
stub "$(printf '%010d' "$L")" > "$W/stub"
[ "$(wc -c < "$W/stub")" -eq $((L - 1)) ] || { echo "pack.sh: stub length changed" >&2; exit 1; }
cat "$W/stub" "$W/payload.tgz" > "$OUT.part"
chmod 0755 "$OUT.part"
mv "$OUT.part" "$OUT"
echo "pack.sh: $OUT ($(wc -c < "$OUT") bytes, $(cat "$B/VERSION"), payload $ID, STATE_FILES=$STATE_FILES$([ "$XE_D3" = 1 ] && echo ' XE_COLD=disk3'))"
