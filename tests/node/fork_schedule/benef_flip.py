# benef_flip.py <number> <in> <out>: block <number>'s R line with its
# beneficiary's last byte's low bit flipped (lengths unchanged); its B line
# keeps the original hash.
import sys
num, src, dst = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def item(b, i):  # payload start and end of the RLP item at i
    c = b[i]
    if c < 0x80: return i, i + 1
    if c < 0xb8: return i + 1, i + 1 + c - 0x80
    if c < 0xc0:
        n = c - 0xb7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
    if c < 0xf8: return i + 1, i + 1 + c - 0xc0
    n = c - 0xf7; l = int.from_bytes(b[i + 1:i + 1 + n], "big"); return i + 1 + n, i + 1 + n + l
def nth(b, lst, k):  # the offset of the k-th item of the list at lst
    i = item(b, lst)[0]
    for _ in range(k): i = item(b, i)[1]
    return i
out = []; cur = None; done = 0
for ln in open(src).read().split("\n"):
    if ln.startswith("B "): cur = int(ln.split()[1])
    if ln.startswith("R ") and cur == num:
        h = ln[2:]; pre = "0x" if h.startswith("0x") else ""
        b = bytearray(bytes.fromhex(h[len(pre):]))
        hdr = nth(b, 0, 0)           # TempoHeader
        inner = None
        # the alloy header is TempoHeader's first list field
        i = item(b, hdr)[0]
        while b[i] < 0xc0: i = item(b, i)[1]
        inner = i
        ben = nth(b, inner, 2)       # parent, ommers, beneficiary
        s, e = item(b, ben)
        assert e - s == 20
        b[e - 1] ^= 1
        ln = "R " + pre + b.hex(); done = 1
    out.append(ln)
assert done
open(dst, "w").write("\n".join(out))
