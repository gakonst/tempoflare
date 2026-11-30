// tl0c: error 111 line 40. #676: under Genesis the 2D nonce gas was
// added to the intrinsic gas before the intrinsic check, so a gas limit
// between the two was rejected instead of run with an unbounded budget.
// The nonce gas is a NonceGas, which a Gas cannot add: only hd_intr_ok
// (which decides per fork whether the check counts it) and hd_intr_total
// (after the check) can. Shape of src-tl/node/handler.tl's hd_aa.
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
fn hd_aa(gl: Gas, base: Gas, nonce: u64) -> u64 {
    let intr: Gas = base;
    let ng: NonceGas = 0;
    if nonce == 0 {
        ng = 2100 + 20000;
    } else {
        ng = 2100 + 2900;
    }
    // the bug: added before the check whatever the fork
    intr = intr + ng;
    let iok = hd_intr_ok(gl, intr, 0, 0);
    if iok == 0 {
        return 10;
    }
    return 0;
}
fn main() -> u64 {
    gas_genesis = 1;
    return hd_aa(30000, 21000, 1);
}
@legacy;
