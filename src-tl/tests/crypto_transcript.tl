// commonware Transcript on the committed vectors: transcript.rs's test
// scenarios, the transcript part of its conformance logs (seeds 0..31) and
// the SAKE / CUPS key schedules (tests/crypto/transcript/fixed.txt), and
// frozen random scripts (tests/crypto/transcript/frozen/random.txt.gz), all
// from a Python port that matched commonware's conformance hashes.
// drivers/transcript.tl checks each line and exits 1 on a mismatch. Run by
// scripts/test.sh.

var ttr_f0: [u8; 64] = "tests/crypto/transcript/fixed.txt";
var ttr_f1: [u8; 64] = "tests/crypto/transcript/frozen/random.txt.gz";
var ttr_lab: [u8; CI_STR] = "transcript";

fn ttr_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(transcript_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(ttr_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    ttr_one(bufaddr(ttr_f0));
    ttr_one(bufaddr(ttr_f1));
    return ci_done(bufaddr(ttr_lab));
}
