// Simplex vote and certificate kinds: commonware-consensus simplex's Notarize,
// Nullify and Finalize, the wire tag of a vote and of a certificate
// (consensus/codec.tl cw_kind), the kind the state machine handles
// (consensus/simplex.tl sx_on_vote, sx_on_cert, sx_emit) and the kind a
// journal record carries besides the anchor records (SX_ANCHOR, SX_ALTANC).
// One enum for all three, so a kind from one is checked to be a kind where
// another expects one (error 82 for a number or another kind).
enum VoteKind {
    Notarize,
    Nullify,
    Finalize,
}

@deterministic;
