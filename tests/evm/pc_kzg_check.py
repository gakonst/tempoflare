#!/usr/bin/env python3
# Check of the KZG point evaluation precompile (0x0a) in src-tl/exec against
# c-kzg-4844's verify_kzg_proof mainnet vectors (tests/evm/pc_kzg_vectors.txt:
# name commitment z y proof output). Usage: tests/evm/pc_kzg_check.py <pctest>
import hashlib, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
OK = (4096).to_bytes(32, 'big') + R.to_bytes(32, 'big')
cases = []
for line in open(os.path.join(here, 'pc_kzg_vectors.txt')):
    name, c, z, y, pf, out = line.split()
    h = lambda x: bytes.fromhex(x[2:]) if x != 'None' else b''
    c, z, y, pf = h(c), h(z), h(y), h(pf)
    vh = b'\x01' + hashlib.sha256(c).digest()[1:]
    inp = vh + z + y + c + pf
    want = (0, 50000, OK) if out == 'true' else (1, 10**6, b'')
    cases.append((name, 10**6, inp, want))
    if out == 'true' and name.endswith('_0'):
        cases.append((name + '/badhash', 10**6, b'\x02' + inp[1:], (1, 10**6, b'')))
        cases.append((name + '/oog', 49999, inp, (1, 49999, b'')))
        cases.append((name + '/short', 10**6, inp[:-1], (1, 10**6, b'')))
inp = ''.join('10 %d %s\n' % (g, x.hex()) for _, g, x, _ in cases)
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split('\n')
bad = 0
for (name, g, x, e), line in zip(cases, out):
    st, gu, hx = (line.split(' ') + [''])[:3]
    if (int(st), int(gu), hx) != (e[0], e[1], e[2].hex()):
        bad += 1
        if bad < 8: print('MISMATCH', name, '->', line[:80], 'want', e[0], e[1])
print('kzg: %d/%d match' % (len(cases) - bad, len(cases)))
sys.exit(1 if bad else 0)

