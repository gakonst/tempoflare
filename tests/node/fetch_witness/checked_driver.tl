// Finite ACTUAL TL-kernel regression driver, prepared but NOT executed here.
// Build against rt.tl, witness_fix/bytes.tl and the exact production kernels.tl file.
var fwt_slot: [u8; 80];
var fwt_ids: [u64; 4];
var fwt_refs: [u64; 4];
var fwt_out: [u8; 8];
var fwt_num0: [u8; 8] = "8192000";
var fwt_num1: [u8; 10] = "8192000e0";
var fwt_num2: [u8; 8] = "8.192e6";
var fwt_num3: [u8; 12] = "81920000e-1";
var fwt_num4: [u8; 13] = "0.8192000E+7";
var fwt_num5: [u8; 16] = "8192000.000e000";
var fwt_num6: [u8; 17] = "9007199254740991";
var fwt_num7: [u8; 21] = "90071992547409910e-1";
var fwt_num8: [u8; 29] = "0e99999999999999999999999999";
var fwt_num9: [u8; 19] = "8192000.0000000001";
var fwt_num10: [u8; 19] = "8191999.9999999999";
var fwt_num11: [u8; 17] = "9007199254740992";
var fwt_num12: [u8; 21] = "1e999999999999999999";
var fwt_num13: [u8; 22] = "1e-999999999999999999";
var fwt_num14: [u8; 3] = "-1";
var fwt_num15: [u8; 3] = "01";
var fwt_num16: [u8; 4] = "1e+";
var fwt_num17: [u8; 3] = "1.";
var fwt_num18: [u8; 3] = ".1";
fn main() -> u64 {
    let p = bufaddr(fwt_slot); let out = bufaddr(fwt_out); let i = 0;
    while i < 80 fuel 80 { store8(p + i, '0'); i = i + 1; }
    i = 0;
    while i <= 80 fuel 81 {
        let want = 1; if i == 64 { want = 0; }
        if fwp_slot_is_word(p, i) != want { return 1; } i = i + 1;
    }
    let pos = 0;
    while pos < 64 fuel 64 {
        let c = 0;
        while c < 256 fuel 256 {
            store8(p + pos, c); let want = 1;
            if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') { want = 0; }
            if fwp_slot_is_word(p, 64) != want { return 2; }
            i = 0;
            while i < 80 fuel 80 {
                let byte = '0'; if i == pos { byte = c; }
                if load8(p + i) != byte { return 3; } i = i + 1;
            }
            c = c + 1;
        }
        store8(p + pos, '0'); pos = pos + 1;
    }
    let block = 0;
    while block <= 32 fuel 33 {
        let local = 0;
        while local <= 1100 fuel 1101 {
            store64(out, 12345); let want = 0;
            if block == 0 || local >= 1000 { want = 1; }
            if fwp_request_id(block, local, out) != want { return 4; }
            let value = 12345; if want == 0 { value = block * 1000 + local; }
            if load64(out) != value { return 5; } local = local + 1;
        }
        block = block + 1;
    }
    store64(out, 17);
    if fwp_request_id(9007199254739, 999, out) != 0 || load64(out) != 9007199254739999 { return 6; }
    store64(out, 17);
    if fwp_request_id(9007199254740, 0, out) != 1 || load64(out) != 17 { return 7; }
    if fwp_request_id(U64_ALL, 0, out) != 1 || load64(out) != 17 { return 8; }
    if fwp_request_id(1, U64_ALL, out) != 1 || load64(out) != 17 { return 9; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num0), 7, out) != 0 || load64(out) != 8192000 { return 10; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num1), 9, out) != 0 || load64(out) != 8192000 { return 11; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num2), 7, out) != 0 || load64(out) != 8192000 { return 12; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num3), 11, out) != 0 || load64(out) != 8192000 { return 13; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num4), 12, out) != 0 || load64(out) != 8192000 { return 14; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num5), 15, out) != 0 || load64(out) != 8192000 { return 15; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num6), 16, out) != 0 || load64(out) != 9007199254740991 { return 16; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num7), 20, out) != 0 || load64(out) != 9007199254740991 { return 17; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num8), 28, out) != 0 || load64(out) != 0 { return 18; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num9), 18, out) != 1 || load64(out) != 17 { return 19; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num10), 18, out) != 1 || load64(out) != 17 { return 20; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num11), 16, out) != 1 || load64(out) != 17 { return 21; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num12), 20, out) != 1 || load64(out) != 17 { return 22; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num13), 21, out) != 1 || load64(out) != 17 { return 23; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num14), 2, out) != 1 || load64(out) != 17 { return 24; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num15), 2, out) != 1 || load64(out) != 17 { return 25; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num16), 3, out) != 1 || load64(out) != 17 { return 26; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num17), 2, out) != 1 || load64(out) != 17 { return 27; }
    store64(out, 17);
    if fwp_numeric_id(bufaddr(fwt_num18), 2, out) != 1 || load64(out) != 17 { return 28; }
    if fwp_insert_response(fwt_ids, fwt_refs, 4, 0, 3, 0) != 0 { return 40; }
    if fwp_insert_response(fwt_ids, fwt_refs, 4, 1, 1, 1) != 0 { return 41; }
    if fwp_insert_response(fwt_ids, fwt_refs, 4, 2, 3, 2) != 0 { return 42; }
    if fwp_insert_response(fwt_ids, fwt_refs, 4, 3, 0, 3) != 0 { return 43; }
    if fwp_insert_response(fwt_ids, fwt_refs, 4, 4, 4, 4) != 1 { return 44; }
    if fwt_ids[0] != 0 || fwt_ids[1] != 1 || fwt_ids[2] != 3 || fwt_ids[3] != 3 { return 45; }
    if fwt_refs[0] != 3 || fwt_refs[1] != 1 || fwt_refs[2] != 0 || fwt_refs[3] != 2 { return 46; }
    return 0;
}
@legacy;
