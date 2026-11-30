#!/usr/bin/env python3
# load_offer.py DURATION LOG[:EXIT] ...: what txgen offered in one load.sh
# phase, pipeline by pipeline. Each LOG is one pipeline's txgen log (its
# bench send's last "Bench send completed" line: sent = calls the RPC
# answered, ok or not; failed = of which errors), EXIT the file holding the
# pipeline's exit status (missing: unknown). Prints, one "<metric> <value>"
# a line, the totals load.sh emitted before (sent, send_failed,
# offered_tps over DURATION), then pipes, pipes_died (pipelines whose bench
# send never reported its totals: it died during the send, so its rate is
# missing from the totals and the node saw a lower offered load from then
# on: the phase is skewed), pipes_failed (pipelines that reported their
# totals and then exited nonzero, as bench-core's post-processing panic:
# the send itself counts) and p<i>_sent_tps for each pipeline (0 for a dead
# one). A dead pipeline is also named on stderr.
# --self-test checks the parser on fixed logs.
import re
import sys

DONE = re.compile(r"Bench send completed; starting post-processing sent=(\d+) success=\d+ failed=(\d+)")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def pipe(log, code):
    """(sent, failed, done, exit status or None) of one pipeline."""
    try:
        t = ANSI.sub("", open(log, errors="replace").read())
    except OSError:
        t = ""
    m = DONE.findall(t)
    rc = None
    if code:
        try:
            rc = int(open(code).read().strip() or "x")
        except (OSError, ValueError):
            rc = None
    if not m:
        return 0, 0, False, rc
    return int(m[-1][0]), int(m[-1][1]), True, rc


def offer(dur, args):
    out = []
    s = f = died = failed = 0
    per = []
    for i, a in enumerate(args):
        log, _, code = a.partition(":")
        ps, pf, done, rc = pipe(log, code)
        s += ps
        f += pf
        if not done:
            died += 1
            print("load_offer: pipeline %d (%s) reported no totals (exit %s): the phase is skewed" % (i, log, "?" if rc is None else rc), file=sys.stderr)
        elif rc not in (None, 0):
            failed += 1
        per.append(round(ps / dur, 1))
    out.append(("sent", s))
    out.append(("send_failed", f))
    out.append(("offered_tps", round(s / dur, 1)))
    out.append(("pipes", len(args)))
    out.append(("pipes_died", died))
    out.append(("pipes_failed", failed))
    for i, v in enumerate(per):
        out.append(("p%d_sent_tps" % i, v))
    return out


def self_test():
    import os
    import tempfile
    d = tempfile.mkdtemp()

    def w(name, text):
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write(text)
        return p
    ok = w("ok.log", "x\n\x1b[32mINFO\x1b[0m bench::send: Bench send completed; starting post-processing sent=0 success=0 failed=0\n"
           "INFO bench::send: Bench send completed; starting post-processing sent=600000 success=599000 failed=1000\n")
    okc = w("ok.exit", "0\n")
    pan = w("pan.log", "INFO bench::send: Bench send completed; starting post-processing sent=300000 success=300000 failed=0\n"
            "thread 'main' panicked at bench-core/src/receipt_metrics.rs:407\n")
    panc = w("pan.exit", "101\n")
    dead = w("dead.log", "INFO bench::send: Starting send\nthread 'main' panicked at bench-core/src/receipt_metrics.rs:407\n")
    deadc = w("dead.exit", "101\n")
    r = dict(offer(60.0, [ok + ":" + okc, pan + ":" + panc, dead + ":" + deadc, os.path.join(d, "none.log")]))
    want = {"sent": 900000, "send_failed": 1000, "offered_tps": 15000.0, "pipes": 4, "pipes_died": 2, "pipes_failed": 1,
            "p0_sent_tps": 10000.0, "p1_sent_tps": 5000.0, "p2_sent_tps": 0.0, "p3_sent_tps": 0.0}
    if r != want:
        print("load_offer self-test: got %r, want %r" % (r, want), file=sys.stderr)
        return 1
    print("load_offer self-test: ok")
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--self-test"]:
        sys.exit(self_test())
    for k, v in offer(float(sys.argv[1]), sys.argv[2:]):
        print(k, v)
