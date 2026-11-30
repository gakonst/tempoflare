// Runs: exit 0. The fixed shape of #676 (src-tl/node/handler.tl hd_aa):
// the nonce gas counts in the intrinsic check from T0 and is added after
// it under Genesis, where a limit it then exceeds still runs.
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
    if iok == 0 {
        return 10;
    }
    intr = hd_intr_total(iok, intr, ng);
    if intr != base + 5000 {
        return 1;
    }
    return 0;
}
fn main() -> u64 {
    gas_genesis = 1;
    if hd_aa(23000, 21000, 5000) != 0 {
        return 2;
    }
    gas_genesis = 0;
    if hd_aa(23000, 21000, 5000) != 10 || hd_intr_req != 26000 {
        return 3;
    }
    if hd_aa(26000, 21000, 5000) != 0 {
        return 4;
    }
    return 0;
}
@legacy;
