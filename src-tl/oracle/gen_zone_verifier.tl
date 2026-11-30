// zone_verifier's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/zone_verifier.tl against ZoneVerifier
// (oracle/src/precompiles/zone_verifier.rs). After NEW and UNIVERSE: CELLS
// (genesis), TIME (T0 + seed % 4096); then per step verify, EXTERNS2, OP,
// CELLS: the sender a portal (portals of zones 1, 7 and 2^32 - 1 are
// addresses 5, 6, 7 of the universe) three times in five, else any address;
// the zone that portal's mostly, else any u64 id of the universe (0..5, 7,
// 2^32 - 1); the configuration [2] (no proof) two times in five, [1] (Nitro)
// three in ten, else any of zone_verifier.rs's five; the proof empty half the
// time, else any of its five. Seed 1 runs at block time 1793718001, that of
// the mainnet batch whose AWS Nitro attestation is proof 5 (zone_verifier.rs),
// and draws that proof one non-empty time in two: under the Nitro
// configuration from zone 1's portal it attests.

const GZV_MSG_LEN = 6;

var gzv_msgs: [u8; GZV_MSG_LEN] = "verify";
var gzv_verify: u64;
var gzv_seed: u64;

fn gen_zone_verifier_init() -> u64 {
    lv_wzero(lv_rqw(0));
    let i = 0;
    while i < 6 fuel 8 {
        lv_st8(lv_rqw(0), i, gzv_msgs[i]);
        i = i + 1;
    }
    gzv_verify = lv_need_op_w(lv_rqw(0));
    return 0;
}

fn gen_zone_verifier_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    gzv_seed = seed;
    if seed == 1 {
        lv_ts = 1793718001;
    }
    lv_time();
    return 0;
}

fn gen_zone_verifier_step(step: u64) -> u64 {
    let s = lv_below(lv_naddr);
    if lv_below(5) < 3 {
        s = 5 + lv_below(3) % 3;
    }
    lv_wcopy(lv_arg(0), lv_addrw(s));
    let z = lv_below(lv_npol);
    if s >= 5 && lv_below(4) != 0 {
        z = 1;
        if s == 6 {
            z = 6;
        } else if s == 7 {
            z = 7;
        }
    }
    lv_wcopy(lv_arg(1), lv_polw(z));
    let c = lv_below(10);
    let config = lv_below(5);
    if c < 4 {
        config = 2;
    } else if c < 7 {
        config = 1;
    }
    lv_wsmall(lv_arg(2), config);
    let proof = 0;
    if lv_below(2) == 0 {
        proof = lv_below(5);
        if gzv_seed == 1 && lv_below(2) == 0 {
            proof = 5;
        }
    }
    lv_wsmall(lv_arg(3), proof);
    lv_externs2(gzv_verify, 0);
    lv_op(gzv_verify, 0);
    lv_cells();
    return 0;
}
