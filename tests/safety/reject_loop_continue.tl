// ok_loop_continue.tl with the continue's guard on sp dropped and the step
// of ch moved past the continue: sp grows without bound around the loop,
// so g_stk[sp] is not proven (error 65 line 17; sp + 1 is, since the mask keeps sp
// at most 4095), and
// the continue may skip the step, so the fuel does not bound the loop
// (error 65 line 16).
@range(1026) var g_sp: u64;
var g_stk: [u64; 1027];
var g_tab: [u64; 256];
const TB = 1126999418470400;

fn f(code: u64) -> u64 {
    let sp = g_sp;
    let ch = 0;
    let s = 0;
    while ch < 16 fuel 32 {
        s = s ^ g_stk[sp];
        let tn = g_tab[(code + ch) & 255];
        if tn < TB {
            sp = (sp + 1) & 4095;
            continue;
        }
        ch = ch + 1;
        break;
    }
    return s;
}

fn main() -> u64 {
    return f(1);
}
