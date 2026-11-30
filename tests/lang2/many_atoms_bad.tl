// lang2 feature i (prover scaling): 22 scalar atoms plus 30 map entry
// atoms and the parameter x (53 atoms, over the old MAX_VARS 48) and
// about 170 facts (over the old MAX_FACTS 128): each atom has two bound
// facts, the invariant chain s0 <= s1 <= ... and one require per entry.
// Mutant: grow0 may move s0 past s1, so ord0 must be rejected.

ledger many_atoms_bad;

state s0: u256;
state s1: u256;
state s2: u256;
state s3: u256;
state s4: u256;
state s5: u256;
state s6: u256;
state s7: u256;
state s8: u256;
state s9: u256;
state s10: u256;
state s11: u256;
state s12: u256;
state s13: u256;
state s14: u256;
state s15: u256;
state s16: u256;
state s17: u256;
state s18: u256;
state s19: u256;
state s20: u256;
state s21: u256;
state m0: map[address] u256;
state m1: map[address] u256;
state m2: map[address] u256;
state m3: map[address] u256;
state m4: map[address] u256;
state m5: map[address] u256;
state m6: map[address] u256;
state m7: map[address] u256;
state m8: map[address] u256;
state m9: map[address] u256;

invariant ord0: s0 <= s1;
invariant ord1: s1 <= s2;
invariant ord2: s2 <= s3;
invariant ord3: s3 <= s4;
invariant ord4: s4 <= s5;
invariant ord5: s5 <= s6;
invariant ord6: s6 <= s7;
invariant ord7: s7 <= s8;
invariant ord8: s8 <= s9;
invariant ord9: s9 <= s10;
invariant ord10: s10 <= s11;
invariant ord11: s11 <= s12;
invariant ord12: s12 <= s13;
invariant ord13: s13 <= s14;
invariant ord14: s14 <= s15;
invariant ord15: s15 <= s16;
invariant ord16: s16 <= s17;
invariant ord17: s17 <= s18;
invariant ord18: s18 <= s19;
invariant ord19: s19 <= s20;
invariant ord20: s20 <= s21;

op grow0(p0: address, p1: address, p2: address, x: u256) {
    require m0[p0] <= s21 else Small;
    require m0[p1] <= s21 else Small;
    require m0[p2] <= s21 else Small;
    require m1[p0] <= s21 else Small;
    require m1[p1] <= s21 else Small;
    require m1[p2] <= s21 else Small;
    require m2[p0] <= s21 else Small;
    require m2[p1] <= s21 else Small;
    require m2[p2] <= s21 else Small;
    require m3[p0] <= s21 else Small;
    require m3[p1] <= s21 else Small;
    require m3[p2] <= s21 else Small;
    require m4[p0] <= s21 else Small;
    require m4[p1] <= s21 else Small;
    require m4[p2] <= s21 else Small;
    require m5[p0] <= s21 else Small;
    require m5[p1] <= s21 else Small;
    require m5[p2] <= s21 else Small;
    require m6[p0] <= s21 else Small;
    require m6[p1] <= s21 else Small;
    require m6[p2] <= s21 else Small;
    require m7[p0] <= s21 else Small;
    require m7[p1] <= s21 else Small;
    require m7[p2] <= s21 else Small;
    require m8[p0] <= s21 else Small;
    require m8[p1] <= s21 else Small;
    require m8[p2] <= s21 else Small;
    require m9[p0] <= s21 else Small;
    require m9[p1] <= s21 else Small;
    require m9[p2] <= s21 else Small;
    require x <= s2 - s0 else TooBig;
    s0 += x;
}
