#!/usr/bin/env python3
"""Network-side profile of an AWS netbench run's validators (TL_NETPROF=1).

  python3 scripts/netbench/netprof.py <run download dir> [...]

The dir is what scripts/netbench/aws.sh leaves per run (gh run download, as
breakdown.py reads it). With TL_NETPROF=1 each validator's stat line
("sx_validator: conn ...", every 10 s) ends with cumulative timing counters
(drivers/sx_validator.tl vd_np_stats; net/peers.tl np_pf_* says what each
bucket times). Per phase and validator this prints, from those counters and
the phase's included transactions (txgen's blocks, as breakdown.py reads
them):
  run     the phase's last stat line over all the phase's included txs
          (the counters start at the node's start: warm-up included)
  window  the stat lines around txgen's window (its first and last block's
          timestamps against the line's at_ms), the counters' difference
          over the transactions of the blocks between them
and for each: us per included tx per bucket, calls per tx, each bucket's
share of the validator thread's wall time, message bytes per tx per channel
(3 blocks, 6 gossip, all), the clock's own cost (2 reads a timed span at the
validator's clock_ns) and the seals not timed (none since the outbound
buffers wrap instead of compacting; older logs counted those after one).
Exclusive buckets (seal open wr rd poll frame) are disjoint and add up;
poll holds its wait. Inclusive buckets (gsend grecv bp ch3s ch3r) hold the
exclusive buckets that ran inside them: "own" is incl less those, so
exclusive + own of every inclusive bucket adds up without double counting.
Also prints each validator's "node: cipher jit" start-up line.
With TL_NSEND (on by default with peers: net/peers.tl's sender processes;
docs/engine/sender.md) the line also has the senders' seal and wr (off the
consensus thread: excl seal and wr there stay 0) and this thread's enq
(framing straight into the senders' ring: excl frame stays 0), printed as
"nsend", enq counted with the thread's exclusive buckets; their
drops/stuck/dead/full/sleeps/lost/kicks, and senders/faults/wraps (the
sender processes, their minor page faults since start-up, their outbound
buffers' wraps). Minor page faults per block (netflt rd/seal: the consensus
thread's np_read calls and the senders' batches of entries sealed;
netflt_store: the block store's copy of each block received; per block
of the run's tip, or of the window's blocks).
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from breakdown import logs  # noqa: E402

EX = ['seal', 'open', 'wr', 'rd', 'poll', 'frame']
IN = ['gsend', 'grecv', 'bp', 'ch3s', 'ch3r']


def grp(s, lab):
    g = re.search(re.escape(lab) + r' ([\d/]+)', s)
    return [int(x) for x in g.group(1).split('/')] if g else None


def parse(s):
    """One stat line's netprof counters, or None."""
    if ' netprof wall_us/tip ' not in s:
        return None
    w = grp(s, 'netprof wall_us/tip')
    d = dict(wall=w[0], tip=w[1], cns=(grp(s, 'clock_ns') or [0])[0],
             xu=grp(s, 'excl_us seal/open/wr/rd/poll/frame'), xn=grp(s, 'excl_n seal/open/wr/rd/poll/frame'),
             iu=grp(s, 'incl_us gsend/grecv/bp/ch3s/ch3r'), inn=grp(s, 'incl_n gsend/grecv/bp/ch3s/ch3r'),
             il=grp(s, 'incl_excl_us gsend/grecv/bp/ch3s/ch3r'), bi=grp(s, 'bytes_in ch0-7'),
             bo=grp(s, 'bytes_out ch0-7'), sealed=(grp(s, 'sealed_all') or [0])[0], at=(grp(s, 'at_ms') or [0])[0],
             nu=grp(s, 'nsend_us seal/wr/enq'), nn=grp(s, 'nsend_n seal/wr/enq'),
             nsealed=(grp(s, 'nsend_sealed') or [0])[0], nd=grp(s, 'nsend drops/stuck/dead/full/sleeps/lost/kicks'),
             ns=grp(s, 'nsend_senders/faults/wraps'), nf=grp(s, 'netflt rd/seal'), nfs=grp(s, 'netflt_store'))
    if None in (d['xu'], d['xn'], d['iu'], d['inn'], d['il'], d['bi'], d['bo']):
        return None
    return d


def sub(a, b):
    """a - b, field by field (b None: a)."""
    if b is None:
        return a
    o = {}
    for k, v in a.items():
        if v is None or b.get(k) is None:
            o[k] = v
        else:
            o[k] = [x - y for x, y in zip(v, b[k])] if isinstance(v, list) else (v - b[k] if k not in ('cns', 'tip', 'at') else v)
    return o


def show(tag, d, txs, nb=0):
    if txs <= 0 or d['wall'] <= 0:
        print(f"      {tag}: no transactions or no time")
        return
    W = d['wall']
    pt = lambda us: f"{us / txs:7.3f} us/tx {100 * us / W:5.2f}%"
    print(f"      {tag}: {txs:,} txs over {W / 1e6:.1f} s of the thread ({txs / (W / 1e6):,.0f} tx/s)")
    xs = 0
    for i, k in enumerate(EX):
        xs += d['xu'][i] if k != 'poll' else 0
        print(f"        excl {k:6} {pt(d['xu'][i])}  {d['xn'][i] / txs:7.4f} calls/tx")
    own = 0
    for i, k in enumerate(IN):
        o = d['iu'][i] - d['il'][i]
        own += o
        print(f"        incl {k:6} {pt(d['iu'][i])}  own {o / txs:7.3f} us/tx  {d['inn'][i] / txs:7.4f} calls/tx")
    nq = d.get('nu') and d.get('nn')
    if nq:
        xs += d['nu'][2]
        print(f"        nsend  enq    {pt(d['nu'][2])}  {d['nn'][2] / txs:7.4f} calls/tx (this thread: framing into the ring)")
        print(f"        nsend  seal   {d['nu'][0] / txs:7.3f} us/tx  {d['nn'][0] / txs:7.4f} calls/tx (the sender process)")
        print(f"        nsend  wr     {d['nu'][1] / txs:7.3f} us/tx  {d['nn'][1] / txs:7.4f} calls/tx (the sender process)")
    if d.get('nd'):
        print("        nsend  drops/stuck/dead/full/sleeps/lost/kicks " + "/".join(str(x) for x in d['nd']))
    if d.get('ns'):
        print("        nsend  senders/faults/wraps " + "/".join(str(x) for x in d['ns']))
    if d.get('nf') and nb > 0:
        st = d['nfs'][0] if d.get('nfs') else 0
        print(f"        faults/block over {nb} blocks: np_read {d['nf'][0] / nb:.1f} senders' seal {d['nf'][1] / nb:.1f} block store {st / nb:.1f}")
    print(f"        sum excl (poll apart{', enq in' if nq else ''}) + own: {pt(xs + own)}; poll {pt(d['xu'][4])}")
    calls = sum(d['xn']) + sum(d['inn']) + (d['nn'][2] if nq else 0)
    print(f"        clock: {calls / txs:.3f} timed spans/tx x 2 reads x {d['cns']} ns = {2 * calls * d['cns'] / 1000 / txs:.3f} us/tx; "
          f"seals not timed {max(0, d['sealed'] - d['xn'][0]):,} of {d['sealed']:,}")
    b = lambda v: f"{v / txs:8.1f}"
    print(f"        bytes/tx in  ch3 {b(d['bi'][3])} ch6 {b(d['bi'][6])} all {b(sum(d['bi']))}")
    print(f"        bytes/tx out ch3 {b(d['bo'][3])} ch6 {b(d['bo'][6])} all {b(sum(d['bo']))} (once per peer)")


def main():
    for run in sys.argv[1:]:
        R = f'{run}/tempo-bench-e2e-multi-region-results'
        for ph, name in ((1, 'baseline-1'), (2, 'feature-1')):
            try:
                rep = json.load(open(f'{R}/{name}/txgen-report.json'))
            except FileNotFoundError:
                continue
            rs = rep['run_stats']
            blocks = [(x['timestamp_ms'], x['tx_count']) for x in rep['blocks'] if rs['start_block'] <= x['number'] <= rs['end_block']]
            print(f"== {run} {name}: {rep['metadata'].get('git-ref', '')} included {rs['total_txs']:,} txs "
                  f"({rs['avg_tps']:,.0f} tx/s) blocks {rs['start_block']}-{rs['end_block']}")
            L = logs(f'{R}/cloud-artifacts/us-east-1', ph)
            for v, ls in sorted(L.items()):
                cj = next((s.strip() for s in ls if s.startswith('node: cipher jit ')), '(no "node: cipher jit" line)')
                ck = next((s.strip() for s in ls if s.startswith('node: netprof on ')), '')
                P = [p for p in (parse(s) for s in ls if s.startswith('sx_validator: ')) if p]
                print(f"  v{v}: {cj}{'; ' + ck if ck else ''}")
                if not P:
                    print("    no netprof counters (TL_NETPROF unset?)")
                    continue
                show('run', P[-1], rs['total_txs'], P[-1]['tip'])
                if blocks:
                    t0, t1 = blocks[0][0], blocks[-1][0]
                    a = [p for p in P if p['at'] <= t0]
                    a = a[-1] if a else None
                    e = next((p for p in P if p['at'] >= t1), P[-1])
                    lo = a['at'] if a else 0
                    txs = sum(n for t, n in blocks if lo < t <= e['at'])
                    nb = sum(1 for t, n in blocks if lo < t <= e['at'])
                    show(f"window ({'start' if a is None else a['at']}..{e['at']} ms)", sub(e, a), txs, nb)


if __name__ == '__main__':
    main()
