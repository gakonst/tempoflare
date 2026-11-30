#!/bin/sh
# Keychain validation boundary mutants (handler.tl hd_kc_validate = tempo
# crates/evm/src/handler.rs prepare_keychain / AccountKeychain
# validate_keychain_authorization, and hd_ka_apply = apply_key_authorization
# -> authorize_key).
# usage: tests/node/keychain/run.sh <tlc> [extra vector files...]   (repo root)
# Builds the import driver with handler.tl's HD_KADEBUG = 1 (one
# "KA <block> <now> <mode> <sender> <key> <keys slot> <row>" line per
# keychain-signed tx or key authorization; mode 0 existing access key,
# 1 same-tx authorization and use, 2 root-signed authorization in a
# root-signed tx, 3 admin delegation) and HD_DEBUG = 1 ("INV <reason> ..." per
# invalid tx), runs it over tests/node/keychain/*.txt.gz (presto_kc_revoke also
# calls the keychain precompile's revokeKey, node/pc_kc.tl; devnet_load_auth,
# blocks 392..394, and devnet_load_kc, 403..405, are scripts/mixnet/load.sh's
# drivers/node_load.tl kinds 6 and 7 on a tempo v1.18.3 --dev chain over the
# localnet genesis, every receipt status 1: 4 root-signed key authorizations
# with spending limits, 11 V2 keychain-signed transfers and 8 sponsored
# transactions) plus the extra files,
# requires each unmutated file to import with gas and receipts matching and
# no invalid tx, and for the first KA line of each mode per file rewrites the
# keys[sender][key] row in the block's prestate (S line; added when the
# trace lacks it):
#   mode 0/3: rv revoked -> INV 60 (KeyAlreadyRevoked); nf expiry 0 -> INV 61
#     (KeyNotFound); ex expiry = block timestamp -> INV 62 (KeyExpired);
#     ok expiry = timestamp + 1 -> valid; ty another signature type -> INV 63
#     (from T1);
#   mode 1/2: ex the new key already exists -> INV 68 (KeyAlreadyExists);
#     rv the new key was revoked -> INV 68 (KeyAlreadyRevoked).
# Same env seams as check.sh. Prints one line per case and
# "keychain cases=<n> pass=<p> fail=<f>"; exit 1 on any failure.
set -eu
TLC=$1; shift
S=src-tl
D=tests/node
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
sed -e 's/^const HD_KADEBUG = 0;/const HD_KADEBUG = 1;/' -e 's/^const HD_DEBUG = 0;/const HD_DEBUG = 1;/' $S/node/handler.tl > "$OUT/handler.tl"
grep -q '^const HD_KADEBUG = 1;' "$OUT/handler.tl" && grep -q '^const HD_DEBUG = 1;' "$OUT/handler.tl" || { echo "HD_KADEBUG / HD_DEBUG const not found"; exit 1; }
# sources.sh's handler list, with handler.tl replaced by the debug copy.
HF=$(unset HANDLER_FILES; . "$S/node/sources.sh" > /dev/null; echo $HANDLER_FILES)
export HANDLER_FILES=$(echo " $HF " | sed "s| $S/node/handler.tl | $OUT/handler.tl |")
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
V="$S/node/vectors.tl"
SIG="$S/node/sighash.tl $S/node/authhash.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
files=""
for gz in $D/keychain/*.txt.gz; do n=$(basename "$gz" .txt.gz); gzip -dc "$gz" > "$OUT/$n.txt"; files="$files $OUT/$n.txt"; done
for f in "$@"; do files="$files $f"; done
KC=0xaaaaaaaa00000000000000000000000000000000
cases=0; pass=0; fail=0
# row <hex64> <mutation> <now>: the mutated AuthorizedKey row (byte 31 type,
# 23..30 expiry, 22 enforce_limits, 21 is_revoked, 20 is_admin)
row() { python3 -c "
import sys
r=bytearray(bytes.fromhex('$1')); m='$2'; now=int('$3')
if m=='rv': r[21]=1
elif m=='nf': r[23:31]=(0).to_bytes(8,'big')
elif m=='ex': r[23:31]=now.to_bytes(8,'big')
elif m=='ok': r[23:31]=(now+1).to_bytes(8,'big')
elif m=='ty': r[31]^=1
elif m=='new': r[23:31]=(2**64-1).to_bytes(8,'big'); r[31]=0
elif m=='rev': r[:]=bytes(32); r[21]=1
print(r.hex())"; }
for f in $files; do
  n=$(basename "$f" .txt)
  "$OUT/import" < "$f" > "$OUT/base.log" 2>&1 || { echo "FAIL $n: import exited $?"; fail=$((fail+1)); continue; }
  sum=$(grep '^blocks=' "$OUT/base.log" | tr ' ' '\n' | grep -E '^(executed|gas_ok|receipts_ok)=' | tr '\n' ' ')
  nb=$(grep -c '^B ' "$f")
  if [ "$sum" != "executed=$nb gas_ok=$nb receipts_ok=$nb " ] || grep -q '^INV ' "$OUT/base.log"; then
    echo "FAIL $n base: $sum $(grep -m1 '^INV ' "$OUT/base.log" || true)"; fail=$((fail+1)); continue
  fi
  echo "$n: $(grep -c '^KA ' "$OUT/base.log") keychain txs / authorizations, $sum"
  chain=$(grep -m1 '^C ' "$f" || true)
  grep '^KA ' "$OUT/base.log" | awk '!seen[$4]++' > "$OUT/picks"
  while read -r _ blk now mode sender key slot val; do
    awk -v b="$blk" '/^B /{s=($2==b)} s' "$f" > "$OUT/blk.txt"
    case $mode in
      0|3) muts="rv:60 nf:61 ex:62 ok:- ty:63";;
      *) muts="new:68 rev:68";;
    esac
    for mw in $muts; do
      m=${mw%%:*}; want=${mw#*:}
      v=$(row "$val" "$m" "$now")
      { if [ -n "$chain" ]; then echo "$chain"; fi
        awk -v a="$KC" -v k="$slot" -v v="$v" '
          $1=="S" && tolower($2)==a && $3==k { $4=v; done=1 }
          $1=="R" && !done { print "S " a " " k " " v; done=1 }
          { print }' "$OUT/blk.txt"; } > "$OUT/mut.txt"
      "$OUT/import" < "$OUT/mut.txt" > "$OUT/mut.log" 2>&1 || true
      cases=$((cases+1))
      got=$(grep -m1 '^INV ' "$OUT/mut.log" | awk '{print $2}' || true)
      rej=$(grep -m1 "^reject $blk " "$OUT/mut.log" || true)
      ok=0
      if [ "$want" = - ]; then
        [ -z "$got" ] && [ -z "$rej" ] && ok=1
      else
        [ "$got" = "$want" ] && case "$rej" in *tx_invalid*) ok=1;; esac
      fi
      if [ $ok = 1 ]; then pass=$((pass+1)); r=ok; else fail=$((fail+1)); r=FAIL; fi
      echo "$r $n $blk mode=$mode $m sender=$sender key=$key row=$v: want=$want got=${got:-none} ${rej:-accepted}"
    done
  done < "$OUT/picks"
done
echo "keychain cases=$cases pass=$pass fail=$fail"
[ $fail = 0 ]
