// Bounded genuine callers, no replacements for crypto/state/executor. stdin:
// 256 expected byte parities, then two existing tempo_txs.txt fixture rows.
// A failure reports case id, actual, expected and makes the native exit 1.
var nv_checks: u64;
var nv_failed: u64;
var nv_sig: [u8; 66];
var nv_hash: [u8; 32];
var nv_sender: [u8; 20];
var nv_out: [u8; 20];

fn nv_ck(id: u64, got: u64, want: u64) -> u64 {
    nv_checks = nv_checks + 1;
    if got != want {
        nv_failed = nv_failed + 1;
        put('F'); put(' '); put_num(id);
        put(' '); put_num(got); put(' '); put_num(want); put('\n');
    }
    return 0;
}

// Invalid format must return before both np_use and np_sv_type assignment.
// Check with zero gas (would be OOG if charged first) and sufficient gas
// (would expose a charge even if the format check still eventually runs).
fn nv_invalid(id: u64, len: u64, gas: u64) -> u64 {
    np_sv_type = 99;
    np_out_len = 99;
    cf_gas = gas;
    let i = 0;
    while i < 20 fuel 20 {
        nv_out[i] = 165;
        i = i + 1;
    }
    nv_ck(id, np_sig_recover(bufaddr(nv_hash), bufaddr(nv_sig), len, bufaddr(nv_out)), PcStatus.Rev);
    nv_ck(id + 1, cf_gas, gas);
    nv_ck(id + 2, np_sv_type, 99);
    nv_ck(id + 3, np_out_len, 4);
    nv_ck(id + 4, np_be(np_o(), 4), 0x257aa23b);
    i = 0;
    while i < 20 fuel 20 {
        nv_ck(id + 5 + i, nv_out[i], 165);
        i = i + 1;
    }
    return 0;
}

fn nv_byte(v: u64, want: u64) -> u64 {
    let id = 1000 + v * 100;
    nv_ck(id, sig_normalize_v(v), want);
    nv_sig[64] = v;
    sg_par = 99;
    sg_prim = SigType(99);
    sg_r = 0;
    sg_s = 0;
    sg_v = 999;
    let rc = SIG_E_PARITY;
    let par = 99;
    if want < 2 {
        rc = 0;
        par = want;
    }
    nv_ck(id + 1, sig_prim(bufaddr(nv_sig), 65), rc);
    nv_ck(id + 2, sg_par, par);
    nv_ck(id + 3, sg_prim, SigType.Secp);
    nv_ck(id + 4, sg_r, bufaddr(nv_sig));
    nv_ck(id + 5, sg_s, bufaddr(nv_sig) + 32);
    nv_ck(id + 6, sg_v, v);
    if want == 2 {
        nv_invalid(id + 10, 65, 0);
        nv_invalid(id + 40, 65, 4000);
    }
    return 0;
}

// Each committed real signature must recover its frozen expected sender
// through raw, 27/28 and two EIP-155 v encodings, paying precisely 3000 gas.
fn nv_real(id: u64, parity: u64) -> u64 {
    nv_ck(id, get_hex(bufaddr(nv_hash), 32), 32);
    nv_ck(id + 1, get_hex(bufaddr(nv_sig), 32), 32);
    nv_ck(id + 2, get_hex(bufaddr(nv_sig) + 32, 32), 32);
    nv_ck(id + 3, get_dec(), parity);
    nv_ck(id + 4, get_hex(bufaddr(nv_sender), 20), 20);
    let k = 0;
    while k < 4 fuel 4 {
        let v = parity;
        if k == 1 { v = 27 + parity; }
        if k == 2 { v = 35 + parity; }
        if k == 3 { v = 253 + parity; }
        nv_sig[64] = v;
        np_sv_type = 99;
        cf_gas = 4000;
        let i = 0;
        while i < 20 fuel 20 {
            nv_out[i] = 165;
            i = i + 1;
        }
        nv_ck(id + 10 + k * 10, np_sig_recover(bufaddr(nv_hash), bufaddr(nv_sig), 65, bufaddr(nv_out)), PcStatus.Ok);
        nv_ck(id + 11 + k * 10, cf_gas, 1000);
        nv_ck(id + 12 + k * 10, np_sv_type, 0);
        nv_ck(id + 13 + k * 10, mem_eq(bufaddr(nv_out), bufaddr(nv_sender), 20), 1);
        k = k + 1;
    }
    // A valid format with insufficient gas is OOG, not InvalidFormat.
    cf_gas = 2999;
    nv_ck(id + 60, np_sig_recover(bufaddr(nv_hash), bufaddr(nv_sig), 65, bufaddr(nv_out)), PcStatus.Oog);
    nv_ck(id + 61, cf_gas, 2999);
    return 0;
}

fn main() -> u64 {
    np_init();
    read_in();
    let v = 0;
    while v < 256 fuel 256 {
        let want = get_dec();
        nv_ck(1, want <= 2, 1);
        nv_byte(v, want);
        v = v + 1;
    }
    nv_ck(2, sig_normalize_v(256), 1);
    nv_ck(3, sig_normalize_v(257), 0);
    nv_ck(4, sig_normalize_v(18446744073709551614), 1);
    nv_ck(5, sig_normalize_v(18446744073709551615), 0);
    // Unsupported primitive tag 0 outside the exact 65-byte branch.
    nv_sig[0] = 0;
    nv_invalid(30000, 0, 4000);
    nv_invalid(30100, 1, 4000);
    nv_invalid(30200, 64, 4000);
    nv_invalid(30300, 66, 4000);
    nv_real(31000, 0);
    nv_real(32000, 1);
    skip_sp();
    nv_ck(6, ip, in_len);
    put('s'); put('i'); put('g'); put('_'); put('v');
    put(' '); put_num(nv_checks); put(' '); put_num(nv_failed); put('\n');
    flush();
    if nv_failed != 0 { return 1; }
    return 0;
}
@legacy;
