// tl0c: error 116 line 33. #676's other shape: the intrinsic total with
// the nonce gas taken before the intrinsic check. hd_intr_total takes the
// check's IntrOk, which is checked only after hd_intr_ok's result is
// tested, so the total cannot precede the check.
unit Gas;
unit NonceGas;
sealed IntrOk = hd_intr_ok;
var gas_genesis: u64;
var hd_intr_req: u64;
fn hd_intr_ok(gl: Gas, intr: Gas, ng: NonceGas, floor: Gas) -> IntrOk {
    let need: Gas = intr;
    if gas_genesis == 0 {
        let n: u64 = ng;
        need = intr + n;
    }
    if gl < need || gl < floor {
        hd_intr_req = need;
        if gl >= need {
            hd_intr_req = floor;
        }
        return 0;
    }
    return 1;
}
fn hd_intr_total(ok: IntrOk, intr: Gas, ng: NonceGas) -> Gas {
    let n: u64 = ng;
    return intr + n;
}
fn hd_aa(gl: Gas, base: Gas, ng: NonceGas) -> u64 {
    let intr: Gas = base;
    let iok = hd_intr_ok(gl, intr, ng, 0);
    // the total before the check's result is tested
    intr = hd_intr_total(iok, intr, ng);
    if iok == 0 {
        return 10;
    }
    return 0;
}
fn main() -> u64 {
    gas_genesis = 1;
    return hd_aa(30000, 21000, 5000);
}
@legacy;
