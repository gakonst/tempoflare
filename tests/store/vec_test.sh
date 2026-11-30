#!/bin/sh
# Converter check: builds src-tl/store/drivers/{trie,genesis,rlp}_vec.tl and
# diffs their line output on every vector file against an independent
# Python reference of the same format. The MPT driver consumes these lines.
# Usage: sh tests/store/vec_test.sh   (from the repository root; TLC
# overrides the compiler path, OUT=dir keeps the generated .lines files).
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
T=${TMPDIR:-/tmp}/tl-store-vec.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
V=tests/store/vectors
for d in trie_vec genesis_vec rlp_vec; do
    "$TLC" build0 src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl src-tl/store/drivers/$d.tl -o "$T/$d" >/dev/null || exit 1
done
cat > "$T/ref.py" <<'EOF'
import json, sys
kind, arg = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
doc = json.loads(sys.stdin.buffer.read().decode(), object_pairs_hook=list)
def hexs(s):  # hex digits kept whole, odd count left-padded
    s = s[2:] if s[:2].lower() == "0x" else s
    int(s or "0", 16)
    s = s.lower()
    return ("0" + s if len(s) % 2 else s) or "-"
def minimal(v):
    h = format(v, "x") if v else ""
    return ("0" + h if len(h) % 2 else h) or "-"
def qty(v, off=0):
    if isinstance(v, int):
        return minimal(v)
    if v[:2].lower() == "0x":
        return minimal(int(v[2:] or "0", 16))
    return minimal(int(v[off:]))
def hexint(s, pad):
    s = s[2:] if s[:2].lower() == "0x" else s
    v = int(s or "0", 16)
    return format(v, "0%dx" % pad) if pad else minimal(v)
def data(s):
    return hexs(s) if s[:2].lower() == "0x" else (s.encode().hex() or "-")
out = []
if kind == "trie":
    for name, t in doc:
        t = dict(t)
        if "in" not in t or "root" not in t:
            continue
        out.append("T " + name)
        if arg == "secure":
            out.append("S")
        for k, v in t["in"]:
            out.append("D " + data(k) if v is None else "P %s %s" % (data(k), data(v)))
        out.append("R " + hexint(t["root"], 64))
elif kind == "genesis":
    for key, val in doc:
        if key != "alloc":
            continue
        for addr, acct in val:
            a = {k: v for k, v in acct if v is not None}
            out.append("A %s %s %s %s" % (hexint(addr, 40), qty(a["nonce"]) if "nonce" in a else "-",
                       qty(a["balance"]) if "balance" in a else "-", hexs(a["code"]) if "code" in a else "-"))
            for slot, v in a.get("storage", []):
                out.append("K %s %s" % (hexint(slot, 64), hexint(v, 0)))
    if arg:
        out.append("R " + (arg[2:] if arg[:2].lower() == "0x" else arg).lower())
elif kind == "rlp":
    def tree(v):
        if isinstance(v, int):
            return minimal(v)
        if isinstance(v, str):
            return qty(v, 1) if v[:1] == "#" else (v.encode().hex() or "-")
        return "[" + "".join(" " + tree(x) for x in v) + " ]"
    for name, t in doc:
        t = dict(t)
        out.append("T " + name)
        if t["in"] not in ("INVALID", "VALID"):
            out.append("I " + tree(t["in"]))
        out.append(("X " if t["in"] == "INVALID" else "V ") + hexs(t["out"]))
sys.stdout.write("".join(l + "\n" for l in out))
EOF
pass=0
fail=0
check() { # check KIND FILE [ARG]
    while :; do
        "$T/$1_vec" ${3:+"$3"} < "$2" > "$T/got" 2>"$T/err"; r=$?
        grep -q 'Text file busy' "$T/err" || break
    done
    python3 "$T/ref.py" "$1" ${3:+"$3"} < "$2" > "$T/want"
    if [ $r -ne 0 ]; then
        echo "FAIL $1 $2: exit $r $(cat "$T/err")"; fail=$((fail+1))
    elif cmp -s "$T/got" "$T/want"; then
        pass=$((pass+1))
        echo "ok $1 $2: $(grep -c '^[TA]' "$T/got") tests/accounts, $(wc -l < "$T/got") lines"
        if [ -n "${OUT:-}" ]; then mkdir -p "$OUT"; cp "$T/got" "$OUT/$(basename "$2" .json).lines"; fi
    else
        echo "FAIL $1 $2: differs from the Python reference"; fail=$((fail+1))
    fi
}
for f in trietest trieanyorder trietestnextprev; do check trie $V/$f.json; done
for f in trietest_secureTrie trieanyorder_secureTrie hex_encoded_securetrie_test; do check trie $V/$f.json secure; done
while read -r name root; do
    if [ "$root" = unknown ]; then check genesis $V/$name.json; else check genesis $V/$name.json "$root"; fi
done < $V/state_roots.txt
for f in rlptest invalidRLPTest rlp_random_example; do check rlp $V/$f.json; done
echo "vec_test: $pass passed, $fail failed"
[ $fail -eq 0 ]
