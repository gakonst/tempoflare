#!/usr/bin/env python3
# Check of the EIP-2537 BLS12-381 precompiles (0x0b-0x11) in src-tl/exec
# against crypto's vendored vectors (tests/crypto/eip2537: ethereum/EIPs
# assets/eip-2537/*.json, msm as .json.gz, and go-ethereum's geth-*.json),
# through the exec precompile entry (gas schedule and status mapping).
# Usage: tests/evm/pc_bls_check.py <pctest binary> [vector dir]
#   PC_ONLY=12,14   only these precompile numbers
#   PC_QUICK=1      skip the large msm_G1/msm_G2 .json.gz files
import gzip, json, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
d = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, '..', 'crypto', 'eip2537')
ADDR = {'add_G1': 11, 'msm_G1': 12, 'mul_G1': 12, 'add_G2': 13, 'msm_G2': 14, 'mul_G2': 14,
        'pairing_check': 15, 'map_fp_to_G1': 16, 'map_fp2_to_G2': 17,
        'blsG1Add': 11, 'blsG1MultiExp': 12, 'blsG2Add': 13, 'blsG2MultiExp': 14,
        'blsPairing': 15, 'blsMapG1': 16, 'blsMapG2': 17}
only = os.environ.get('PC_ONLY')
cases = []
for fn in sorted(os.listdir(d)):
    gz = fn.endswith('.json.gz')
    if not (fn.endswith('.json') or gz): continue
    if gz and os.environ.get('PC_QUICK'): continue
    base = fn[:-len('.json.gz')] if gz else fn[:-len('.json')]
    if base.startswith('geth-'): base = base[5:]
    if base.endswith('_bls'): base = base[:-4]
    if base.startswith('pippenger-'): base = base[10:]   # ethereum/EIPs' pippenger-msm_G1/G2 vectors
    fail = base.startswith('fail-')
    n = ADDR[base[5:] if fail else base]
    if only and str(n) not in only.split(','): continue
    for v in json.load(gzip.open(os.path.join(d, fn)) if gz else open(os.path.join(d, fn))):
        inp = bytes.fromhex(v['Input'])
        if fail or 'Expected' not in v: cases.append((fn + ':' + v['Name'], n, inp, None, None))
        else: cases.append((fn + ':' + v['Name'], n, inp, bytes.fromhex(v['Expected']), v.get('Gas')))
# pctest reads its stdin as hex into rt's 1 MiB source buffer: drop inputs
# over 512 KiB (geth's g1msm-4877, 780 KB, is the only one).
big = [c[0] for c in cases if len(c[2]) > 1 << 19]
cases = [c for c in cases if len(c[2]) <= 1 << 19]
G = 10**9
out = []
def run(lines):
    if lines: out.extend(subprocess.run([sys.argv[1]], input=''.join(lines).encode(), capture_output=True, check=True).stdout.decode().split('\n')[:-1])
batch = []
for _, n, x, _, _ in cases:  # one pctest per ~128 KiB of hex: its stdin and arena are bounded
    line = '%d %d %s\n' % (n, G, x.hex())
    if batch and sum(map(len, batch)) + len(line) > 1 << 17: run(batch); batch = []
    batch.append(line)
run(batch)
bad = 0; skip = 0
for (name, n, x, e, gas), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    if st == '2': skip += 1; continue
    if e is None: ok = st == '1'
    else: ok = st == '0' and hx == e.hex() and (gas is None or int(gu) == gas)
    if not ok:
        bad += 1
        if bad < 10: print('MISMATCH', name, '->', line[:90], 'want', (e or b'').hex()[:40], gas)
print('bls: %d/%d match, %d unsupported, %d over 512 KiB not run' % (len(cases) - bad - skip, len(cases), skip, len(big)))
sys.exit(1 if bad or skip else 0)

