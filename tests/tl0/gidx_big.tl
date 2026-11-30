// expect: exit 0
// Elements of global arrays that reach past 2^31 (an address that fits a
// disp32, the array's end past it): loads, u8 loads, stores of lone and
// computed values, constant indexes past a disp32, and the index evaluated
// before the stored value.
var w: [u64; 536870912];
var b: [u8; 3221225472];
var seq: u64;

fn ix(i: u64) -> u64 {
    seq = wadd(wmul(seq, 10), 1);
    return i;
}

fn val(v: u64) -> u64 {
    seq = wadd(wmul(seq, 10), 2);
    return v;
}

fn main() -> u64 {
    let z = argc() >> 4;
    let i = 536870911 + z;
    w[i] = 7;
    w[(i - 3) + z] = w[i] + 5;
    if w[i - 3] != 12 {
        return 1;
    }
    w[536870910] = 9;
    if w[536870910] + z != 9 {
        return 2;
    }
    if w[(z << 4) + 536870894] + w[(i >> 1) + 268435456] != 7 {
        return 3;
    }
    let j = z + 3221225471;
    b[j] = 200;
    b[j - (z + 1)] = b[j] + 50;
    if b[3221225470] != 250 {
        return 4;
    }
    b[(j >> 1) + z] = 3;
    if b[1610612735] + b[j] != 203 {
        return 5;
    }
    b[3221225469] = 17;
    if b[j - 2] != 17 {
        return 6;
    }
    w[ix(i - 5)] = val(41) + z;
    if seq != 12 || w[536870906] != 41 {
        return 7;
    }
    b[ix(j - 6)] = val(255) - z;
    if seq != 1212 || b[3221225465] != 255 {
        return 8;
    }
    if w[0] + b[0] + w[z] != 0 {
        return 9;
    }
    return 0;
}
@legacy;
