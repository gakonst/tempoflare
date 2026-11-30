// gen0 unit test (tests/gen0/run.sh): plain inputs as wide as their
// externs. An address or bytes32 input is a whole word the host sets
// (var P_in_CELL: [u8; 32]), so the op compares all of it, not its low 8
// bytes; a u64 input stays a u64.

ledger inw;

state verdict: u256;

extern owner_of: map[u64] address;
extern tag_of: map[u64] bytes32;
extern limit_of: map[u64] u64;

op check(sender: address, k: u64, t: bytes32, n: u64) {
    verdict = 0;
    if sender == owner_of[k] && t == tag_of[k] && n <= limit_of[k] {
        verdict = 1;
    }
}

node account t_acct;
node ghost verdict;
node input owner_of;
node input tag_of;
node input limit_of;
node entry check;
