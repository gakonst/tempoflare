// Precompiles 0x0b-0x11: BLS12-381 operations (EIP-2537, Prague). The
// operations (encodings, curve and subgroup checks, MSM, pairing, map to
// G1/G2) are crypto/bls12381_eip2537.tl's bls2537_call; this file holds the
// gas schedule (with the MSM discount tables) and the status mapping.

@deterministic;

// Discount tables (EIP-2537), 4 decimal digits per k = 1..128.
var pcb_d1: [u8; 512] = "10000949084807970764075007380728071907120705069806920687068206770673066906650661065806540651064806450642064006370635063206300627062506230621061906170615061306110609060806060604060306010599059805960595059305920591058905880586058505840582058105800579057705760575057405730572057005690568056705660565056405630562056105600559055805570556055505540553055205510550054905480547054705460545054405430542054105400540053905380537053605360535053405330532053205310530052905280528052705260525052505240523052205220521052005200519";
var pcb_d2: [u8; 512] = "10001000092308840855083208120796078207700759074907400732072407170711070406990693068806830679067406700666066306590655065206490646064306400637063406320629062706240622062006180615061306110609060706060604060206000598059705950593059205900589058705860584058305820580057905780576057505740573057105700569056805670566056505630562056105600559055805570556055505540553055205520551055005490548054705460545054505440543054205410541054005390538053705370536053505350534053305320532053105300530052905280528052705260526052505240524";

// MSM gas for k pairs: k * mul * discount(k) / 1000.
@halts("unreviewed") @pre(k < 67108864) fn pc_bls_msm_gas(k: u64, g2: u64) -> Gas {
    if k < 1 {
        return 0;
    }
    let o = 508;            // 4 * (min(k, 128) - 1)
    if k < 128 {
        o = 4 * (k - 1);
    }
    if o > 508 { rt_fatal(99); return 0; }
    let d = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let c = pcb_d1[o + i];
        if g2 == 1 {
            c = pcb_d2[o + i];
        }
        if c < '0' || c > '9' || d > 999 { rt_fatal(99); return 0; }
        d = d * 10 + (c - '0');
        i = i + 1;
    }
    let m = 12000;
    if g2 == 1 {
        m = 22500;
    }
    if k >= 67108864 || m > 22500 || d > 9999 { rt_fatal(99); return 0; }
    return k * m * d / 1000;
}

// Gas of precompile n (0x0b..0x11) on len input bytes; saturates.
@total @pre(len < 4294967296) fn pc_bls_gas(n: u64, len: u64) -> Gas {
    if n == 11 {
        return 375;
    }
    if n == 13 {
        return 600;
    }
    if n == 16 {
        return 5500;
    }
    if n == 17 {
        return 23800;
    }
    if n == 12 {
        return pc_bls_msm_gas(len / 160, 0);
    }
    if n == 14 {
        return pc_bls_msm_gas(len / 288, 1);
    }
    return 32600 * (len / 384) + 37700;
}

// bls2537_init runs in exec_init (init.tl).
@span(buf, len) fn pc_bls(n: u64, buf: u64, off: Off, len: Len) -> u64 {
    // bls2537_call's bound (10^6 G1 MSM pairs): far past what any gas
    // limit pays for, so pc_call never gets here with more
    if len > 160000000 {
        return 1;
    }
    let k = bls2537_call(n, pc_inp(buf, off, len), len, pc_outp());
    if k == 0 {
        return 1;
    }
    pc_out_len = k;
    return 0;
}
unitless pc_bls_gas.len "the input's byte length; the EIP-2537 formula multiplies its pair count (len / 384) by gas per pair, which the unit rules would read as a Len, so it stays plain";
