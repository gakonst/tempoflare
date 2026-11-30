// A loop whose continue carries a local back to the head: the state at the
// continue joins the widened head invariant (sp < tn >> 40 <= 1024 there,
// at most 1026 on entry), so g_stk[sp] and the store to g_sp are proven;
// the step of ch ahead of the continue still bounds the loop (16 <= 32).
@range(1026) var g_sp: u64;
var g_stk: [u64; 1027];
var g_tab: [u64; 256];
const TB = 1126999418470400;

@total fn f(code: u64) -> u64 {
    let sp = g_sp;
    let ch = 0;
    let s = 0;
    while ch < 16 fuel 32 {
        ch = ch + 1;
        s = s ^ g_stk[sp];
        let tn = g_tab[(code + ch) & 255];
        if tn < TB && sp < (tn >> 40) {
            sp = sp + 1;
            continue;
        }
        break;
    }
    g_sp = sp;
    return s;
}

fn main() -> u64 {
    g_tab[2] = 3 << 40;
    g_tab[3] = 9 << 40;
    return f(1);
}
