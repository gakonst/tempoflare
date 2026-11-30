#!/usr/bin/env python3
"""Reference model of tempolang's datadir v1 state, for tests/store/datadir.sh.

Prints genesis.sh-style lines (C/G/E/... lines kept, then each account's A
line followed by its non-zero S lines) of the state Rust tempo holds after:

  datadir_oracle.py GENESIS_LINES [--dump FILE]... [--regenesis G2_LINES ADDR...]

  --dump: init-from-binary-dump (RUST_SEMANTICS.md 3): every dump address
    must be a genesis account (else exit 3), zero values are skipped, final
    storage = genesis non-zero slots U dump non-zero entries, and a key held
    more than once takes the numerically largest value.
  --regenesis: each ADDR's account is replaced by G2's, and its whole storage
    by G2's non-zero slots (RUST_SEMANTICS.md 4); other lines (C/G/...) come
    from G2.
Feed the output to drivers/node_state_full.tl for the root.
"""
import struct, sys

def parse(path):
    hdr, accts, order, slots = [], {}, [], {}
    for ln in open(path):
        t = ln.split()
        if not t:
            continue
        if t[0] == "A":
            a = t[1].lower()
            accts[a] = ln.rstrip("\n")
            order.append(a)
            slots.setdefault(a, {})
        elif t[0] == "S":
            a, s, v = t[1].lower(), int(t[2], 16), int(t[3], 16)
            if v:
                slots[a][s] = max(v, slots[a].get(s, 0))
        else:
            hdr.append(ln.rstrip("\n"))
    return hdr, accts, order, slots

def read_dump(path):
    with open(path, "rb") as f:
        while True:
            h = f.read(40)
            if not h:
                return
            if len(h) < 40 or h[:8] != b"TEMPOSB\0":
                sys.exit("bad dump header")
            ver, flags = struct.unpack(">HH", h[8:12])
            n = struct.unpack(">Q", h[32:40])[0]
            if ver != 1 or flags != 0 or n == 0:
                sys.exit("bad dump header fields")
            addr = "0x" + h[12:32].hex()
            body = f.read(64 * n)
            if len(body) != 64 * n:
                sys.exit("truncated dump")
            for i in range(n):
                e = body[64 * i:64 * i + 64]
                yield addr, int.from_bytes(e[:32], "big"), int.from_bytes(e[32:], "big")

def main():
    a = sys.argv[1:]
    hdr, accts, order, slots = parse(a[0])
    dumps, regen, raddrs = [], None, []
    i = 1
    while i < len(a):
        if a[i] == "--dump":
            dumps.append(a[i + 1]); i += 2
        elif a[i] == "--regenesis":
            regen = a[i + 1]; raddrs = [x.lower() for x in a[i + 2:]]; break
        else:
            sys.exit("usage")
    for d in dumps:
        for addr, s, v in read_dump(d):
            if addr not in accts:
                print("dump address not in genesis: " + addr, file=sys.stderr)
                sys.exit(3)
            if v:
                st = slots[addr]
                st[s] = max(v, st.get(s, 0))
    if regen:
        h2, a2, o2, s2 = parse(regen)
        hdr = h2
        for r in raddrs:
            if r not in a2:
                sys.exit(3)
            if r not in accts:
                order.append(r)
            accts[r] = a2[r]
            slots[r] = dict(s2[r])
    out = sys.stdout
    for h in hdr:
        out.write(h + "\n")
    for addr in order:
        out.write(accts[addr] + "\n")
        for s, v in sorted(slots[addr].items()):
            out.write("S %s %064x %064x\n" % (addr, s, v))

if __name__ == "__main__":
    main()
