// lang2 opaque values in map2 and opaque copies between same-type cells.
ledger opaque2;

state pair: map[u64][u64] bytes32;
state who: map[u64][u64] address;
state last: bytes32;
state names: map[u64] bytes32;
state boss: address;

op copy(i: u64, j: u64) {
    require pair[i][j] != 0 else Empty;
    last = pair[i][j];
    names[i] = pair[j][i];
    pair[i][j] = names[j];
    who[i][j] = boss;
    boss = who[j][i];
}
