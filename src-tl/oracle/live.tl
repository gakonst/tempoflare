// The oracle's live driver core (build after rt.tl u256.tl lex.tl parse.tl
// num.tl prover.tl check.tl interp.tl sys.tl oracle/trc.tl, the native side
// (exec/word.tl node/pc_lg.tl x86.tl errs.tl, the program's gen0 module and
// oracle/native_g0.tl, or oracle/native_off.tl alone) and
// oracle/replay.tl, then the generators oracle/gen_*.tl; the driver is
// drivers/oracle_live.tl). It runs tl-ref (oracle/src/bin/tl-ref.rs) as a
// child over two pipes, generates a random session of docs/ARCHITECTURE.md, Oracle
// (v2) requests from a seed, and hands every request/reply pair to
// replay.tl's rp_pair, which runs the op on the tl side and compares it with
// the reference exactly as a recorded trace is replayed. Optionally the
// session is written as a trace ("TLORTRC3", then the frames, repeated
// replies as DELTAs: oracle/trc.tl), which
// drivers/oracle_replay.tl replays with the same verdicts.
//
// A seed's session: NEW (fork, 4 actors; for a program other than tip20
// also its program word and the seed), UNIVERSE, then the program's
// generator: gen_<p>_start(seed) (the genesis CELLS, ...) and
// gen_<p>_step(step) per step. The generators:
//
//   tip20             oracle/gen_tip20.tl (the former Rust full::gen_step)
//   fee_manager       oracle/gen_fee_manager.tl
//   tip403_registry   oracle/gen_tip403_registry.tl
//   nonce             oracle/gen_nonce.tl
//   validator_config  oracle/gen_validator_config.tl
//   stablecoin_dex    oracle/gen_stablecoin_dex.tl
//   account_keychain  oracle/gen_account_keychain.tl
//   tip20_factory     oracle/gen_tip20_factory.tl
//   address_registry  oracle/gen_address_registry.tl
//   receive_policy_guard  oracle/gen_receive_policy_guard.tl
//   configurable_account  oracle/gen_configurable_account.tl
//   current_committee oracle/gen_current_committee.tl
//   zone_factory      oracle/gen_zone_factory.tl
//   validator_config_v2 oracle/gen_validator_config_v2.tl
//   storage_credits   oracle/gen_storage_credits.tl
//   tip20_channel_reserve  oracle/gen_tip20_channel_reserve.tl
//   signature_verifier  oracle/gen_signature_verifier.tl
//   zone_verifier     oracle/gen_zone_verifier.tl
//
// The generator interface (each gen_<p>.tl defines these three):
//
//   gen_<p>_init()       once, after the program is checked: look up its ops
//                        and states (lv_need_op_w, lv_need_state_w: exit 2
//                        when the program lacks one), weights;
//   gen_<p>_start(seed)  after NEW and UNIVERSE: the genesis CELLS (any
//                        ghost cells first: lv_skip[state] = 1 keeps a state
//                        out of lv_list()), TIME, with its own lv_ask()s;
//   gen_<p>_step(step)   one step, with its own lv_ask()s: every OP or ENV is
//                        followed by CELLS (m = 0), so the tl side compares
//                        (after OP) or loads (after anything else).
//
// What a generator uses from here: lv_next / lv_below (splitmix64, seeded
// with the seed), the universe (UNIVERSE's reply: lv_na actors first among
// lv_naddr addresses at lv_addr; bytes32 keys lv_nb32 at lv_b32, which for
// the programs beyond tip20 are their words; u64 keys lv_npol at lv_pol),
// lv_list, lv_get (a cell of the tl side, which holds the reference's values
// right after a CELLS), lv_args / lv_arg (an op's arguments), lv_externs2,
// lv_witness (the reference fills the op's WITNESS arguments in lv_args; a
// generator never draws them), lv_op (OP with lv_args and lv_ctx context
// words; counts ok ops), lv_env4 (ENV with the four words at rq_w; counts
// env steps), lv_time (TIME lv_ts), lv_cells (CELLS, m = 0). Each generator
// keeps its own names in its own message array.
//
// Random draws are splitmix64, so a (program, fork, seed, steps) is one
// session.

const LV_ACTORS = 4;
const LV_T0 = 1750000000;
const LV_MAX_CREATED = 10;
const LV_N_W = 26;
const LV_MSG_LEN = 1081;
const LV_MAX_U = 64;
const LV_RB = 1048576;

// Generator slots: interp.tl's local slots, free between ops.
const LV_SUP = 65542;
const LV_CAP = 65543;
const LV_R0 = 65544;
const LV_R1 = 65545;
const LV_ONE = 65546;
const LV_X = 65547;

var lv_msgs: [u8; LV_MSG_LEN] = "live: cannot write the trace\nlive: tl-ref closed its input\nlive: tl-ref sent no reply\nlive: tl-ref error: live: bad UNIVERSE reply\nlive: too many cells\nlive: the program lacks op live: the program lacks state live: NEW failed\nlive: T seed :  ops ( ok),  matched,  divergences,  env,  permits ( times\nlive:  ok)\ntransfertransfer_with_memotransfer_fromtransfer_from_with_memoapprovemintmint_with_memoburnburn_with_memoburn_blockedburn_atset_supply_cappauseunpausechange_transfer_policy_idgrant_rolerevoke_rolerenounce_roleset_role_adminpermitset_logo_uriset_next_quote_tokencomplete_quote_token_updatedistribute_rewardset_reward_recipientclaim_rewardsbalanceallowancetotal_supplysupply_capsendertokenurimemocreatecompoundmodifyvalidwrong_keywrong_noncewrong_deadlinebad_vflip_vtip20fee_managertip403_registrynoncevalidator_configfeeslive: no generator for this program\nstablecoin_dexaccount_keychaintip20_factoryaddress_registryreceive_policy_guardconfigurable_accountcurrent_committeezone_factoryvalidator_config_v2storage_creditstip20_channel_reservesignature_verifierzone_verifier";

@total fn lv_put(o: u64, n: u64) -> u64 {
    if o > LV_MSG_LEN {
        lv_die(2);
        return 0;
    }
    if n > LV_MSG_LEN - o {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel LV_MSG_LEN {
        let k = o + i;
        if k >= LV_MSG_LEN {
            break;
        }
        put(lv_msgs[k]);
        i = i + 1;
    }
    return 0;
}

@total fn lv_die(code: u64) -> ! {
    flush();
    exit(code);
    return 0;
}

// ---- random draws (splitmix64) ----

var lv_rng: u64;

@total fn lv_next() -> u64 {
    lv_rng = wadd(lv_rng, 0x9e3779b97f4a7c15);
    let z = lv_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// A draw below n; n == 0 halts (it trapped on % 0).
@total fn lv_below(n: u64) -> u64 {
    if n == 0 {
        lv_die(2);
        return 0;
    }
    return lv_next() % n;
}

// Checked u64 arithmetic for the generators: halts where the operator
// trapped.
@total fn lv_add(a: u64, b: u64) -> u64 {
    if b > U64_MAX - a {
        lv_die(2);
        return 0;
    }
    return a + b;
}

@total fn lv_sub(a: u64, b: u64) -> u64 {
    if b > a {
        lv_die(2);
        return 0;
    }
    return a - b;
}

@total fn lv_mul(a: u64, b: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    let p = wmul(a, b);
    if p / a != b {
        lv_die(2);
        return 0;
    }
    return p;
}

// ---- words and names ----

// Whether src[s..e] spells lv_msgs[o..o + n].
@total fn lv_src_is(s: u64, e: u64, o: u64, n: u64) -> u64 {
    if e < s {
        lv_die(2);
        return 0;
    }
    if e > MAX_SRC {
        lv_die(2);
        return 0;
    }
    if s > MAX_SRC {
        lv_die(2);
        return 0;
    }
    if o > LV_MSG_LEN {
        lv_die(2);
        return 0;
    }
    if n > LV_MSG_LEN - o {
        lv_die(2);
        return 0;
    }
    if e - s != n {
        return 0;
    }
    if n > 64 {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        let a = s + i;
        let b = o + i;
        if a >= MAX_SRC {
            lv_die(2);
            return 0;
        }
        if b >= LV_MSG_LEN {
            lv_die(2);
            return 0;
        }
        if src[a] != lv_msgs[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The word buffers (fixed arrays, so every word of them is a proven span);
// lv_addr, lv_role, ... keep their addresses for the generators.
const LV_WB = 2048;
var lv_hdr_buf: [u8; 8];
var lv_zw_buf: [u8; 32];
var lv_args_buf: [u8; 384];
var lv_ctx_buf: [u8; 256];
var lv_addr_buf: [u8; LV_WB];
var lv_role_buf: [u8; LV_WB];
var lv_uri_buf: [u8; LV_WB];
var lv_pol_buf: [u8; LV_WB];
var lv_b32_buf: [u8; LV_WB];

// Word accessors: word i of each buffer; an index past the buffer halts.
@total @span(return, 32) fn lv_arg(i: u64) -> u64 {
    if i >= MAX_PARAMS {
        lv_die(2);
        return bufaddr(lv_args_buf);
    }
    return bufaddr(lv_args_buf) + i * 32;
}

@total @span(return, 32) fn lv_ctxw(i: u64) -> u64 {
    if i >= 8 {
        lv_die(2);
        return bufaddr(lv_ctx_buf);
    }
    return bufaddr(lv_ctx_buf) + i * 32;
}

@total @span(return, 32) fn lv_addrw(i: u64) -> u64 {
    if i >= LV_MAX_U {
        lv_die(2);
        return bufaddr(lv_addr_buf);
    }
    return bufaddr(lv_addr_buf) + i * 32;
}

@total @span(return, 32) fn lv_rolew(i: u64) -> u64 {
    if i >= LV_MAX_U {
        lv_die(2);
        return bufaddr(lv_role_buf);
    }
    return bufaddr(lv_role_buf) + i * 32;
}

@total @span(return, 32) fn lv_uriw(i: u64) -> u64 {
    if i >= LV_MAX_U {
        lv_die(2);
        return bufaddr(lv_uri_buf);
    }
    return bufaddr(lv_uri_buf) + i * 32;
}

@total @span(return, 32) fn lv_polw(i: u64) -> u64 {
    if i >= LV_MAX_U {
        lv_die(2);
        return bufaddr(lv_pol_buf);
    }
    return bufaddr(lv_pol_buf) + i * 32;
}

@total @span(return, 32) fn lv_b32w(i: u64) -> u64 {
    if i >= LV_MAX_U {
        lv_die(2);
        return bufaddr(lv_b32_buf);
    }
    return bufaddr(lv_b32_buf) + i * 32;
}

@total @span(return, 32) fn lv_zww() -> u64 {
    return bufaddr(lv_zw_buf);
}

// Word k of the request and reply frames (replay.tl's rq_buf, rp_buf).
@total @span(return, 32) fn lv_rqw(k: u64) -> u64 {
    if k >= FW_CAP {
        lv_die(2);
        return bufaddr(rq_buf);
    }
    return bufaddr(rq_buf) + k * 32;
}

@total @span(return, 32) fn lv_rpw(k: u64) -> u64 {
    if k >= FW_CAP {
        lv_die(2);
        return bufaddr(rp_buf);
    }
    return bufaddr(rp_buf) + k * 32;
}

// Limb j of the word at w; byte i of the word at w = v.
@total @span(w, 32) fn lv_ld64(w: u64, j: u64) -> u64 {
    if j >= 4 {
        lv_die(2);
        return 0;
    }
    return load64(w + j * 8);
}

@total @span(w, 32) fn lv_st8(w: u64, i: u64, v: u64) -> u64 {
    if i >= 32 {
        lv_die(2);
        return 0;
    }
    store8(w + i, v & 255);
    return 0;
}

@total @span(w, 32) fn lv_wzero(w: u64) -> u64 {
    store64(w, 0);
    store64(w + 8, 0);
    store64(w + 16, 0);
    store64(w + 24, 0);
    return 0;
}

@total @span(w, 32) fn lv_wsmall(w: u64, v: u64) -> u64 {
    lv_wzero(w);
    store64(w, v);
    return 0;
}

@total @span(d, 32, a, 32) fn lv_wcopy(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        store64(d + j * 8, load64(a + j * 8));
        j = j + 1;
    }
    return 0;
}

// The word at w = slot a.
@total @span(w, 32) fn lv_wslot(w: u64, a: u64) -> u64 {
    if a >= U_LIMBS / 4 {
        lv_die(2);
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        store64(w + j * 8, limb[a * 4 + j]);
        j = j + 1;
    }
    return 0;
}

// The name word lv_msgs[o..o + n] at w.
@total @span(w, 32) fn lv_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 {
        lv_die(2);
        return 0;
    }
    if o > LV_MSG_LEN {
        lv_die(2);
        return 0;
    }
    if n > LV_MSG_LEN - o {
        lv_die(2);
        return 0;
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= LV_MSG_LEN || i >= 32 {
            break;
        }
        store8(w + i, lv_msgs[k]);
        i = i + 1;
    }
    return 0;
}

// The name word src[s..e] at w.
@total @span(w, 32) fn lv_name_src(w: u64, s: u64, e: u64) -> u64 {
    if e < s {
        lv_die(2);
        return 0;
    }
    if e > MAX_SRC {
        lv_die(2);
        return 0;
    }
    if s > MAX_SRC {
        lv_die(2);
        return 0;
    }
    lv_wzero(w);
    let i = 0;
    while i < e - s && i < 32 fuel 32 {
        let k = s + i;
        if k >= MAX_SRC || i >= 32 {
            break;
        }
        store8(w + i, src[k]);
        i = i + 1;
    }
    return 0;
}

@total fn lv_find_op(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if i >= MAX_OPS {
            break;
        }
        if lv_src_is(op_s[i], op_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

@total fn lv_find_state(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if i >= MAX_STATES {
            break;
        }
        if lv_src_is(st_s[i], st_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// ---- the session with tl-ref ----

var lv_wfd: u64;
var lv_hdr: u64;
var lv_rec: u64;
var lv_rfd: u64;
var lv_rb: u64;
var lv_rb_buf: [u8; 1048640];
@range(LV_RB) var lv_rbn: u64;

@total fn lv_rec_flush() -> u64 {
    if lv_rbn > 0 {
        if sys_write_all(lv_rfd, bufaddr(lv_rb_buf), lv_rbn) {
            lv_put(0, 29);
            lv_die(2);
        }
    }
    lv_rbn = 0;
    return 0;
}

// Append 8 * k bytes at a to the trace.
// Append the nb bytes at a (a multiple of 8) to the trace.
@total @span(a, nb) fn lv_rec_bytes(a: u64, nb: u64) -> u64 {
    if nb > LV_RB - lv_rbn {
        lv_rec_flush();
    }
    if nb > LV_RB {
        if sys_write_all(lv_rfd, a, nb) {
            lv_put(0, 29);
            lv_die(2);
        }
        return 0;
    }
    let o = lv_rbn;
    if nb > LV_RB - o {
        lv_die(2);
        return 0;
    }
    let b = bufaddr(lv_rb_buf);
    let i = 0;
    while i < nb fuel LV_RB {
        if nb - i < 8 {
            break;
        }
        let q = o + i;
        if q > LV_RB {
            lv_die(2);
            return 0;
        }
        store64(b + q, load64(a + i));
        i = i + 8;
    }
    let e = o + nb;
    if e > LV_RB {
        lv_die(2);
        return 0;
    }
    lv_rbn = e;
    return 0;
}

@total @span(w, TC_FWB) fn lv_rec_frame(tag: u64, n: u64, w: u64) -> u64 {
    if n > FW_CAP {
        lv_die(2);
        return 0;
    }
    store64(bufaddr(lv_hdr_buf), tag | (n << 32));
    lv_rec_bytes(bufaddr(lv_hdr_buf), 8);
    lv_rec_bytes(w, n * 32);
    return 0;
}

// Send the request (tag, n words already at rq_w), read its reply into
// rp_*, record both, and apply the pair to the tl side. Returns the reply's
// status; an ERROR reply prints its message and exits 2.
@total fn lv_ask(tag: u64, n: u64) -> u64 {
    if n > FW_CAP {
        lv_die(2);
        return 0;
    }
    rq_tag = tag;
    rq_n = n;
    store64(bufaddr(lv_hdr_buf), tag | (n << 32));
    if sys_write_all(lv_wfd, bufaddr(lv_hdr_buf), 8) || sys_write_all(lv_wfd, rp_rqb(), n * 32) {
        lv_put(29, 30);
        lv_die(2);
    }
    if !tr_frame(rp_rpb()) {
        lv_put(59, 27);
        lv_die(2);
    }
    rp_tag = fr_tag;
    rp_n = fr_n;
    if lv_rec {
        lv_rec_frame(rq_tag, rq_n, rp_rqb());
        tc_enc(rq_tag, rp_tag, rp_n, rp_rpb());
        if tc_delta {
            lv_rec_frame(tc_tag, tc_n, tc_obuf());
        } else {
            lv_rec_frame(tc_tag, tc_n, rp_rpb());
        }
    }
    if rp_tag == 2 {
        lv_put(86, 20);
        let k = rp_n;
        if k > FW_CAP {
            lv_die(2);
            return 0;
        }
        let i = 0;
        while i < k fuel FW_CAP {
            put_nm(lv_rpw(i));
            i = i + 1;
        }
        put('\n');
        lv_die(2);
    }
    rp_pair();
    return rp_tag;
}

// ---- the universe (UNIVERSE's reply) ----

@range(LV_MAX_U) var lv_na: u64;
@range(LV_MAX_U) var lv_naddr: u64;
@range(LV_MAX_U) var lv_nrole: u64;
@range(LV_MAX_U) var lv_nuri: u64;
@range(LV_MAX_U) var lv_npol: u64;
@range(LV_MAX_U) var lv_nb32: u64;
@capacity(LV_MAX_U, drop) var lv_nsimple: u64;
var lv_addr: u64;
var lv_role: u64;
var lv_uri: u64;
var lv_pol: u64;
var lv_b32: u64;
var lv_simple: [u64; LV_MAX_U];
var lv_zw: u64;

// Word i of universe list kind (0 addresses, 1 roles, 2 logo URIs, 3 u64
// keys).
@total @span(return, 32) fn lv_uw(kind: u64, i: u64) -> u64 {
    if kind == 0 {
        return lv_addrw(i);
    }
    if kind == 1 {
        return lv_rolew(i);
    }
    if kind == 2 {
        return lv_uriw(i);
    }
    return lv_polw(i);
}

// List kind's n words = the reply's words from at; returns at + n.
@total fn lv_take(kind: u64, at: u64, n: u64) -> u64 {
    if n > LV_MAX_U {
        lv_die(2);
        return 0;
    }
    if at > FW_CAP {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel LV_MAX_U {
        lv_wcopy(lv_uw(kind, i), lv_rpw(at + i));
        i = i + 1;
    }
    return at + n;
}

@total @span(a, 32, b, 32) fn lv_wsame(a: u64, b: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        if load64(a + j * 8) != load64(b + j * 8) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// A universe count from the reply's word k: halts past LV_MAX_U.
@total fn lv_ucount(k: u64) -> u64 {
    let v = lv_ld64(lv_rpw(k), 0);
    if v > LV_MAX_U {
        lv_put(106, 25);
        lv_die(2);
        return 0;
    }
    return v;
}

// Key i of the roles (nrole of them) then the logo URI ids.
@total @span(return, 32) fn lv_keyw(i: u64, nrole: u64) -> u64 {
    if i >= nrole {
        return lv_uriw(i - nrole);
    }
    return lv_rolew(i);
}

@total fn lv_universe() -> u64 {
    if lv_ask(T_UNIVERSE, 0) != 0 || rp_n < 6 {
        lv_put(106, 25);
        lv_die(2);
    }
    let na = lv_ucount(0);
    let naddr = lv_ucount(1);
    let nrole = lv_ucount(2);
    let nuri = lv_ucount(3);
    let npol = lv_ucount(4);
    let nsimple = lv_ucount(5);
    let total = 6 + naddr + nrole + nuri + npol + nsimple;
    let nk = nrole + nuri;
    if nk > LV_MAX_U {
        lv_put(106, 25);
        lv_die(2);
        return 0;
    }
    if rp_n != total || na == 0 || na > naddr || (nsimple == 0 && lv_prog == LV_TIP20) {
        lv_put(106, 25);
        lv_die(2);
        return 0;
    }
    lv_na = na;
    lv_naddr = naddr;
    lv_nrole = nrole;
    lv_nuri = nuri;
    lv_npol = npol;
    lv_nsimple = nsimple;
    let at = lv_take(0, 6, naddr);
    at = lv_take(1, at, nrole);
    at = lv_take(2, at, nuri);
    at = lv_take(3, at, npol);
    let i = 0;
    while i < nsimple fuel LV_MAX_U {
        lv_simple[i] = lv_ld64(lv_rpw(at + i), 0);
        i = i + 1;
    }
    // bytes32 keys: the roles, then the logo URI ids not already there.
    lv_nb32 = 0;
    i = 0;
    while i < nk fuel LV_MAX_U {
        let w = lv_keyw(i, nrole);
        let dup = 0;
        let j = 0;
        while j < lv_nb32 fuel LV_MAX_U {
            if lv_wsame(lv_b32w(j), w) {
                dup = 1;
            }
            j = j + 1;
        }
        if !dup && lv_nb32 < LV_MAX_U {
            lv_wcopy(lv_b32w(lv_nb32), w);
            lv_nb32 = lv_nb32 + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The key domain of a key type (parse.tl: 0 address, 2 u64, 3 bytes32).
@total fn lv_dom_n(ty: u64) -> u64 {
    if ty == 0 {
        return lv_naddr;
    }
    if ty == 2 {
        return lv_npol;
    }
    if ty == 3 {
        return lv_nb32;
    }
    return 1;
}

@total @span(return, 32) fn lv_dom(ty: u64, i: u64) -> u64 {
    if ty == 0 {
        return lv_addrw(i);
    }
    if ty == 2 {
        return lv_polw(i);
    }
    if ty == 3 {
        return lv_b32w(i);
    }
    return lv_zww();
}

// The genesis CELLS request at rq_w: every cell of the program's own state
// (but those lv_skip names) over the universe; returns its word count.
@total fn lv_list() -> u64 {
    let n = 0;
    let s = 0;
    while s < n_states fuel MAX_STATES {
        if s >= MAX_STATES {
            break;
        }
        if !st_ext[s] && !lv_skip[s] {
            let n0 = 1;
            if st_kind[s] >= 1 {
                n0 = lv_dom_n(st_k0ty[s]);
            }
            let n1 = 1;
            if st_kind[s] == 2 {
                n1 = lv_dom_n(st_k1ty[s]);
            }
            if n0 > LV_MAX_U || n1 > LV_MAX_U {
                lv_die(2);
                return 0;
            }
            let i = 0;
            while i < n0 fuel LV_MAX_U {
                let j = 0;
                while j < n1 fuel LV_MAX_U {
                    if n >= MAX_CELLS {
                        lv_put(131, 21);
                        lv_die(2);
                        return 0;
                    }
                    let w = lv_rqw(n * 3);
                    lv_name_src(w, st_s[s], st_e[s]);
                    lv_wzero(lv_rqw(n * 3 + 1));
                    lv_wzero(lv_rqw(n * 3 + 2));
                    if st_kind[s] >= 1 {
                        lv_wcopy(lv_rqw(n * 3 + 1), lv_dom(st_k0ty[s], i));
                    }
                    if st_kind[s] == 2 {
                        lv_wcopy(lv_rqw(n * 3 + 2), lv_dom(st_k1ty[s], j));
                    }
                    n = n + 1;
                    j = j + 1;
                }
                i = i + 1;
            }
        }
        s = s + 1;
    }
    if n > MAX_CELLS {
        lv_die(2);
        return 0;
    }
    return n * 3;
}

// ---- programs and the generator interface (above) ----

const LV_TIP20 = 0;
const LV_FEES = 1;
const LV_TIP403 = 2;
const LV_NONCE = 3;
const LV_VALCFG = 4;
const LV_DEX = 5;
const LV_KEYCHAIN = 6;
const LV_FACTORY = 7;
const LV_ADDRREG = 8;
const LV_RPG = 9;
const LV_CONFACCT = 10;
const LV_COMMITTEE = 11;
const LV_ZONES = 12;
const LV_VALCFG2 = 13;
const LV_STORE = 14;
const LV_RESERVE = 15;
const LV_SIGVER = 16;
const LV_ZONEVER = 17;
const LV_NPROG = 18;
var lv_prog: u64;
var lv_skip: [u64; MAX_STATES];
var lv_ctx: u64;

// Program k's name in lv_msgs: its offset and length.
@total fn lv_pn_o(k: u64) -> u64 {
    if k == LV_FEES {
        return 780;
    }
    if k == LV_TIP403 {
        return 791;
    }
    if k == LV_NONCE {
        return 806;
    }
    if k == LV_VALCFG {
        return 811;
    }
    if k == LV_DEX {
        return 867;
    }
    if k == LV_KEYCHAIN {
        return 881;
    }
    if k == LV_FACTORY {
        return 897;
    }
    if k == LV_ADDRREG {
        return 910;
    }
    if k == LV_RPG {
        return 926;
    }
    if k == LV_CONFACCT {
        return 946;
    }
    if k == LV_COMMITTEE {
        return 966;
    }
    if k == LV_ZONES {
        return 983;
    }
    if k == LV_VALCFG2 {
        return 995;
    }
    if k == LV_STORE {
        return 1014;
    }
    if k == LV_RESERVE {
        return 1029;
    }
    if k == LV_SIGVER {
        return 1050;
    }
    if k == LV_ZONEVER {
        return 1068;
    }
    return 775;
}

@total fn lv_pn_n(k: u64) -> u64 {
    if k == LV_FEES {
        return 11;
    }
    if k == LV_TIP403 {
        return 15;
    }
    if k == LV_VALCFG || k == LV_KEYCHAIN || k == LV_ADDRREG {
        return 16;
    }
    if k == LV_FACTORY {
        return 13;
    }
    if k == LV_RPG || k == LV_CONFACCT {
        return 20;
    }
    if k == LV_DEX {
        return 14;
    }
    if k == LV_COMMITTEE {
        return 17;
    }
    if k == LV_ZONES {
        return 12;
    }
    if k == LV_VALCFG2 {
        return 19;
    }
    if k == LV_STORE {
        return 15;
    }
    if k == LV_RESERVE {
        return 21;
    }
    if k == LV_SIGVER {
        return 18;
    }
    if k == LV_ZONEVER {
        return 13;
    }
    return 5;
}

// The program of a path: its file name without ".tl" (fees.tl is
// fee_manager); exits 2 on another.
@total @span(p, 4097) fn lv_prog_of_path(p: u64) -> u64 {
    let b = 0;
    let e = 0;
    while e < 4096 fuel 4096 {
        let c = load8(p + e);
        if c == 0 {
            break;
        }
        if c == '/' {
            b = e + 1;
        }
        e = e + 1;
    }
    if e >= 4096 {
        lv_die(2);
        return 0;
    }
    if e >= b + 3 && load8(p + e - 3) == '.' && load8(p + e - 2) == 't' && load8(p + e - 1) == 'l' {
        e = e - 3;
    }
    if b > e {
        lv_die(2);
        return 0;
    }
    let k = 0;
    while k <= LV_NPROG fuel 32 {
        let o = 827;
        let n = 4;
        let prog = LV_FEES;
        if k < LV_NPROG {
            o = lv_pn_o(k);
            n = lv_pn_n(k);
            prog = k;
        }
        if e - b == n {
            let same = 1;
            let i = 0;
            while i < n fuel 32 {
                let q = b + i;
                let m = o + i;
                if q >= 4096 || m >= LV_MSG_LEN {
                    lv_die(2);
                    return 0;
                }
                if load8(p + q) != lv_msgs[m] {
                    same = 0;
                }
                i = i + 1;
            }
            if same {
                return prog;
            }
        }
        k = k + 1;
    }
    lv_put(831, 36);
    lv_die(2);
    return 0;
}

// The op named by the name word w; exits 2 when the program lacks it.
@total @span(w, 32) fn lv_need_op_w(w: u64) -> u64 {
    let op = rp_find_op(w);
    if op == NIL {
        lv_put(152, 27);
        put_nm(w);
        put('\n');
        lv_die(2);
    }
    return op;
}

// The state named by the name word w; exits 2 when the program lacks it.
@total @span(w, 32) fn lv_need_state_w(w: u64) -> u64 {
    let s = rp_find_state(w);
    if s == NIL {
        lv_put(179, 30);
        put_nm(w);
        put('\n');
        lv_die(2);
    }
    return s;
}

var lv_args: u64;
var lv_ts: u64;


@total fn lv_need_state(o: u64, n: u64) -> u64 {
    let s = lv_find_state(o, n);
    if s == NIL {
        lv_put(179, 30);
        lv_put(o, n);
        put('\n');
        lv_die(2);
    }
    return s;
}

// Slot d = the tl side's cell (state s, key words k0, k1).
@total @span(k0, 32, k1, 32) fn lv_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    slot_from(IS_K0, k0);
    slot_from(IS_K1, k1);
    return side_get(d, s, IS_K0, IS_K1);
}

@total fn lv_max(d: u64) -> u64 {
    if d >= U_POOL {
        lv_die(2);
        return 0;
    }
    return u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
}

// d = a + b, or max_u256 on overflow.
@total fn lv_sat_add(d: u64, a: u64, b: u64) -> u64 {
    if d >= U_POOL {
        lv_die(2);
        return 0;
    }
    if a >= U_POOL {
        lv_die(2);
        return 0;
    }
    if b >= U_POOL {
        lv_die(2);
        return 0;
    }
    if u_add(d, a, b) {
        lv_max(d);
    }
    return 0;
}

// d = a - b, or 0 below zero.
@total fn lv_sat_sub(d: u64, a: u64, b: u64) -> u64 {
    if d >= U_POOL {
        lv_die(2);
        return 0;
    }
    if a >= U_POOL {
        lv_die(2);
        return 0;
    }
    if b >= U_POOL {
        lv_die(2);
        return 0;
    }
    if u_sub(d, a, b) {
        u_zero(d);
    }
    return 0;
}


// rq_w = op's name word, then its arguments from lv_args; returns the count.
@total fn lv_op_words(op: u64) -> u64 {
    if op >= MAX_OPS {
        lv_die(2);
        return 0;
    }
    lv_name_src(lv_rqw(0), op_s[op], op_e[op]);
    let np = op_np[op];
    let p = 0;
    while p < np fuel MAX_PARAMS {
        lv_wcopy(lv_rqw(p + 1), lv_arg(p));
        p = p + 1;
    }
    return np + 1;
}

var lv_envs: u64;
var lv_permits: u64;
var lv_pok: u64;
var lv_ops_ok: u64;
var lv_times: u64;

@total fn lv_time() -> u64 {
    lv_wsmall(lv_rqw(0), lv_ts);
    lv_ask(T_TIME, 1);
    lv_times = wadd(lv_times, 1);
    return 0;
}

// CELLS (m = 0): the previous list again.
@total fn lv_cells() -> u64 {
    return lv_ask(T_CELLS, 0);
}

// EXTERNS2: with_op sends op's words (lv_args), for externs priced on them.
@total fn lv_externs2(op: u64, with_op: u64) -> u64 {
    let n = 0;
    if with_op {
        n = lv_op_words(op);
    }
    return lv_ask(T_EXTERNS2, n);
}

// WITNESS: op's words with lv_args (its WITNESS arguments left as drawn,
// such as 0); the reference's reply words go back into lv_args, so the OP
// that follows carries them.
@total fn lv_witness(op: u64) -> u64 {
    let n = lv_op_words(op);
    lv_ask(T_WITNESS, n);
    if op >= MAX_OPS {
        lv_die(2);
        return 0;
    }
    let np = op_np[op];
    let p = 0;
    while p < np fuel MAX_PARAMS {
        if p + 1 >= rp_n {
            break;
        }
        lv_wcopy(lv_arg(p), lv_rpw(p + 1));
        p = p + 1;
    }
    return 0;
}

// OP: op with lv_args, then nctx context words from lv_ctx; returns the
// reply's status (0 OK, 1 REVERT).
@total fn lv_op(op: u64, nctx: u64) -> u64 {
    let n = lv_op_words(op);
    if nctx > 8 {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < nctx fuel 8 {
        lv_wcopy(lv_rqw(n + i), lv_ctxw(i));
        i = i + 1;
    }
    let t = lv_ask(T_OP, n + nctx);
    if t == 0 {
        lv_ops_ok = wadd(lv_ops_ok, 1);
    }
    return t;
}

// ENV with the kind and three words the generator put at rq_w.
@total fn lv_env4() -> u64 {
    lv_envs = wadd(lv_envs, 1);
    return lv_ask(T_ENV, 4);
}

// The program's name word at w.
@total @span(w, 32) fn lv_prog_name(w: u64) -> u64 {
    return lv_name(w, lv_pn_o(lv_prog), lv_pn_n(lv_prog));
}

fn lv_gen_init() -> u64 {
    if lv_prog == LV_FEES {
        return gen_fee_manager_init();
    }
    if lv_prog == LV_TIP403 {
        return gen_tip403_registry_init();
    }
    if lv_prog == LV_NONCE {
        return gen_nonce_init();
    }
    if lv_prog == LV_VALCFG {
        return gen_validator_config_init();
    }
    if lv_prog == LV_DEX {
        return gen_stablecoin_dex_init();
    }
    if lv_prog == LV_KEYCHAIN {
        return gen_account_keychain_init();
    }
    if lv_prog == LV_FACTORY {
        return gen_tip20_factory_init();
    }
    if lv_prog == LV_ADDRREG {
        return gen_address_registry_init();
    }
    if lv_prog == LV_RPG {
        return gen_receive_policy_guard_init();
    }
    if lv_prog == LV_CONFACCT {
        return gen_configurable_account_init();
    }
    if lv_prog == LV_COMMITTEE {
        return gen_current_committee_init();
    }
    if lv_prog == LV_ZONES {
        return gen_zone_factory_init();
    }
    if lv_prog == LV_VALCFG2 {
        return gen_validator_config_v2_init();
    }
    if lv_prog == LV_STORE {
        return gen_storage_credits_init();
    }
    if lv_prog == LV_RESERVE {
        return gen_tip20_channel_reserve_init();
    }
    if lv_prog == LV_SIGVER {
        return gen_signature_verifier_init();
    }
    if lv_prog == LV_ZONEVER {
        return gen_zone_verifier_init();
    }
    return gen_tip20_init();
}

fn lv_gen_start(seed: u64) -> u64 {
    if lv_prog == LV_FEES {
        return gen_fee_manager_start(seed);
    }
    if lv_prog == LV_TIP403 {
        return gen_tip403_registry_start(seed);
    }
    if lv_prog == LV_NONCE {
        return gen_nonce_start(seed);
    }
    if lv_prog == LV_VALCFG {
        return gen_validator_config_start(seed);
    }
    if lv_prog == LV_DEX {
        return gen_stablecoin_dex_start(seed);
    }
    if lv_prog == LV_KEYCHAIN {
        return gen_account_keychain_start(seed);
    }
    if lv_prog == LV_FACTORY {
        return gen_tip20_factory_start(seed);
    }
    if lv_prog == LV_ADDRREG {
        return gen_address_registry_start(seed);
    }
    if lv_prog == LV_RPG {
        return gen_receive_policy_guard_start(seed);
    }
    if lv_prog == LV_CONFACCT {
        return gen_configurable_account_start(seed);
    }
    if lv_prog == LV_COMMITTEE {
        return gen_current_committee_start(seed);
    }
    if lv_prog == LV_ZONES {
        return gen_zone_factory_start(seed);
    }
    if lv_prog == LV_VALCFG2 {
        return gen_validator_config_v2_start(seed);
    }
    if lv_prog == LV_STORE {
        return gen_storage_credits_start(seed);
    }
    if lv_prog == LV_RESERVE {
        return gen_tip20_channel_reserve_start(seed);
    }
    if lv_prog == LV_SIGVER {
        return gen_signature_verifier_start(seed);
    }
    if lv_prog == LV_ZONEVER {
        return gen_zone_verifier_start(seed);
    }
    return gen_tip20_start(seed);
}

fn lv_gen_step(step: u64) -> u64 {
    if lv_prog == LV_FEES {
        return gen_fee_manager_step(step);
    }
    if lv_prog == LV_TIP403 {
        return gen_tip403_registry_step(step);
    }
    if lv_prog == LV_NONCE {
        return gen_nonce_step(step);
    }
    if lv_prog == LV_VALCFG {
        return gen_validator_config_step(step);
    }
    if lv_prog == LV_DEX {
        return gen_stablecoin_dex_step(step);
    }
    if lv_prog == LV_KEYCHAIN {
        return gen_account_keychain_step(step);
    }
    if lv_prog == LV_FACTORY {
        return gen_tip20_factory_step(step);
    }
    if lv_prog == LV_ADDRREG {
        return gen_address_registry_step(step);
    }
    if lv_prog == LV_RPG {
        return gen_receive_policy_guard_step(step);
    }
    if lv_prog == LV_CONFACCT {
        return gen_configurable_account_step(step);
    }
    if lv_prog == LV_COMMITTEE {
        return gen_current_committee_step(step);
    }
    if lv_prog == LV_ZONES {
        return gen_zone_factory_step(step);
    }
    if lv_prog == LV_VALCFG2 {
        return gen_validator_config_v2_step(step);
    }
    if lv_prog == LV_STORE {
        return gen_storage_credits_step(step);
    }
    if lv_prog == LV_RESERVE {
        return gen_tip20_channel_reserve_step(step);
    }
    if lv_prog == LV_SIGVER {
        return gen_signature_verifier_step(step);
    }
    if lv_prog == LV_ZONEVER {
        return gen_zone_verifier_step(step);
    }
    return gen_tip20_step(step);
}

// Buffers; tl-ref's pipes are (wfd, rfd); rec (a NUL-terminated path, or
// 0) is where the session is recorded.
fn lv_init(wfd: u64, rfd: u64, rec: u64) -> u64 {
    rp_alloc();
    tr_fd = rfd;
    tr_len = 0;
    tr_pos = 0;
    tr_eof = 0;
    lv_wfd = wfd;
    lv_hdr = bufaddr(lv_hdr_buf);
    lv_zw = bufaddr(lv_zw_buf);
    lv_args = bufaddr(lv_args_buf);
    lv_ctx = bufaddr(lv_ctx_buf);
    lv_addr = bufaddr(lv_addr_buf);
    lv_role = bufaddr(lv_role_buf);
    lv_uri = bufaddr(lv_uri_buf);
    lv_pol = bufaddr(lv_pol_buf);
    lv_b32 = bufaddr(lv_b32_buf);
    lv_gen_init();
    lv_rec = 0;
    if rec != 0 {
        lv_rfd = sys_open(rec, O_WRONLY_CREAT_TRUNC, 420);
        if slt(lv_rfd, 0) == 1 {
            lv_put(0, 29);
            lv_die(2);
        }
        lv_rb = bufaddr(lv_rb_buf);
        lv_rec = 1;
        store64(bufaddr(lv_hdr_buf), TC_MAGIC3);
        lv_rec_bytes(bufaddr(lv_hdr_buf), 8);
    }
    return 0;
}

// One seed: steps steps on fork. Prints "live: T<fork> seed <seed>: N
// ops (K ok), M matched, D divergences, E env, P permits (Q ok), T times".
fn lv_seed(fork: u64, seed: u64, steps: u64) -> u64 {
    let ops0 = rp_ops;
    let m0 = rp_matched;
    let d0 = rp_div;
    let e0 = lv_envs;
    let p0 = lv_permits;
    let q0 = lv_pok;
    let k0 = lv_ops_ok;
    let t0 = lv_times;
    interp_reset();
    if rp_native {
        nat_reset();
    }
    lv_rng = seed;
    lv_wsmall(lv_rqw(0), fork);
    lv_wsmall(lv_rqw(1), LV_ACTORS);
    let nw = 2;
    if lv_prog != LV_TIP20 {
        lv_prog_name(lv_rqw(2));
        lv_wsmall(lv_rqw(3), seed);
        nw = 4;
    }
    if lv_ask(T_NEW, nw) != 0 {
        lv_put(209, 17);
        lv_die(2);
    }
    lv_universe();
    lv_gen_start(seed);
    let step = 0;
    if steps > 4000000000 {
        lv_die(2);
        return 0;
    }
    while step < steps fuel 4000000000 {
        lv_gen_step(step);
        step = step + 1;
    }
    finish_op();
    lv_put(226, 7);
    put_num(fork);
    lv_put(233, 6);
    put_num(seed);
    lv_put(239, 2);
    put_num(wsub(rp_ops, ops0));
    lv_put(241, 6);
    put_num(wsub(lv_ops_ok, k0));
    lv_put(247, 6);
    put_num(wsub(rp_matched, m0));
    lv_put(253, 10);
    put_num(wsub(rp_div, d0));
    lv_put(263, 14);
    put_num(wsub(lv_envs, e0));
    lv_put(277, 6);
    put_num(wsub(lv_permits, p0));
    lv_put(283, 10);
    put_num(wsub(lv_pok, q0));
    lv_put(247, 6);
    put_num(wsub(lv_times, t0));
    lv_put(293, 7);
    flush();
    return 0;
}

// The end of a session: flush the trace, print the native side's "native:
// N ops, M matched, D divergences (C cells)" when it runs, then the totals
// as "live: N ops (K ok), M matched, D divergences, P permits (Q ok)".
@total fn lv_done() -> u64 {
    if lv_rec {
        lv_rec_flush();
        sys_close(lv_rfd);
    }
    put_cover();
    if rp_native {
        put_native();
    }
    lv_put(300, 6);
    put_num(rp_ops);
    lv_put(241, 6);
    put_num(lv_ops_ok);
    lv_put(247, 6);
    put_num(rp_matched);
    lv_put(253, 10);
    put_num(rp_div);
    lv_put(263, 14);
    put_num(lv_permits);
    lv_put(283, 10);
    put_num(lv_pok);
    lv_put(306, 5);
    return wadd(rp_div, rn_div);
}
@halts("a test or tool: bad input or a failed check stops it");
@kinds("outside the node: compares its LV_ kinds as numbers");
