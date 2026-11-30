// gen0 unit test (tests/gen0/run.sh): cast cells, read through the abi.
// Slot 2's record word 0 has two layouts: a legacy one (lo, its low 16
// bytes) and casts of another (hi, 8 bytes overlapping lo's top half; tk,
// an int16 at bytes 6..7), and it is also read whole (w0, a cast beside
// the fields, a load of its own, as getOrder's version byte). Word 1 packs
// an int16 (t1) and x1, and is also read whole (w1). No op writes the
// record, so neither word has pads. The int16 ghosts return sign-extended
// (returns G int16).

ledger cast_cells;

state lo: map[u64] u256;
state hi: map[u64] u256;
state tk: map[u64] u256;
state w0: map[u64] u256;
state t1: map[u64] u256;
state x1: map[u64] u256;
state w1: map[u64] u256;
state g_lo: u256;
state g_hi: u256;
state g_tk: u256;
state g_w0: u256;
state g_t1: u256;
state g_x1: u256;
state g_w1: u256;

op order(id: u64) {
    g_w0 = w0[id];
    g_lo = lo[id];
    g_hi = hi[id];
    g_tk = tk[id];
    g_t1 = t1[id];
    g_x1 = x1[id];
    g_w1 = w1[id];
}

node account t_acct;
node slot lo = 2 field 16 16;
node slot hi = 2 field 8 16 cast;
node slot tk = 2 field 6 2 cast;
node slot w0 = 2 cast;
node slot t1 = 2 word 1 field 30 2;
node slot x1 = 2 word 1 field 16 8;
node pad 2 word 1 field 24 6 kept;
node pad 2 word 1 field 0 16 kept;
node slot w1 = 2 word 1 cast;
node ghost g_lo;
node ghost g_hi;
node ghost g_tk;
node ghost g_w0;
node ghost g_t1;
node ghost g_x1;
node ghost g_w1;
node abi_group cast_cells;
node abi order = 0x13131313 returns g_w0 g_lo g_hi g_tk int16 g_t1 int16 g_x1 g_w1;
