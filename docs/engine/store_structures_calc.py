
import math, hashlib, time, os
def pois_tail(lam, c):
    # P(X > c)
    p = math.exp(-lam); s = p
    for k in range(1, c+1):
        p *= lam/k; s += p
    return 1 - s
print("Poisson overflow P(X>cap) for 4KiB buckets")
for rec in (40, 64):
    cap = (4096-48)//(rec+2)
    for fill in (0.6,0.7,0.8,0.9):
        lam = cap*fill
        print(f" rec={rec}B cap={cap} fill={fill} lam={lam:.0f} P(overflow)={pois_tail(lam,cap):.2e}")
# counts
for name, slots in (("bloat10gf",163_841_068),("bloat100gf",1_683_721_732)):
    print("==",name, slots)
    disk2 = {"bloat10gf":6.91e9,"bloat100gf":64.09e9}[name]
    pages = disk2/4096
    print(f" disk2 bytes/slot {disk2/slots:.1f}, pages {pages/1e6:.2f}M, dir@16B {pages*16/1e6:.0f} MB")
    for rec in (40,64,96):
        cap=(4096-48)//(rec+2); b = slots/(cap*0.7)
        print(f" fixed rec {rec}B: buckets@70% {b/1e6:.1f}M, disk {b*4096/1e9:.1f} GB")
    # LSM
    print(f" LSM bloom 10 bits/key {slots*10/8/1e9:.2f} GB; index blocks (1 per 4KiB data, 48B) {slots*50/4096*48/1e9:.2f} GB")
    # log-structured with per-key index 8B / 16B
    print(f" per-key RAM index 8B {slots*8/1e9:.1f} GB, 16B {slots*16/1e9:.1f} GB")
    # B+tree (MDBX) ~ 70 B per leaf entry (32 key+ up to 32 val + 8 node hdr), fill 0.7
    leafcap = 4096//(32+8+8+8)  # key 32, val ~8 (3B stripped? mdbx stores 32B in reth: U256 compact), hdr 8
    leaves = slots/(leafcap*0.7)
    fan = 4096//(32+8+8)*0.7
    br = leaves/(fan-1)
    h = 1+math.ceil(math.log(leaves)/math.log(fan))
    print(f" MDBX: leafcap {leafcap}, leaves {leaves/1e6:.1f}M ({leaves*4096/1e9:.1f} GB), branch pages {br/1e6:.2f}M ({br*4096/1e9:.2f} GB), height {h}")
    # trie: branches ~0.38/leaf (zempo), 
    print(f" trie branches ~0.38/leaf: {0.38*slots/1e6:.0f}M nodes; reth-style BranchNodeCompact ~ (hash per child ~ 16*32/ ... )")
# merge write amp: D random updates over P pages
for P in (1.69e6, 15.6e6):
    for D in (1e5, 1e6, 1e7):
        rew = P*(1-math.exp(-D/P))
        print(f" P={P/1e6:.1f}M D={D:.0e}: pages rewritten {rew/1e6:.2f}M, bytes/update {rew*4096/D:.0f}")
# sha3 speed on this host (OpenSSL keccak-f), as a scale for keccak256
for n in (64, 136, 532):
    m=os.urandom(n); N=200000
    t=time.perf_counter()
    for _ in range(N): hashlib.sha3_256(m).digest()
    dt=(time.perf_counter()-t)/N
    print(f" sha3_256 {n}B: {dt*1e9:.0f} ns (python+openssl, hosted Hand)")
