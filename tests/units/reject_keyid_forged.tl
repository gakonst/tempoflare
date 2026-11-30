// tl0c: error 115 line 21
// node/sighash.tl's KeyId (sealed KeyId = tx_keyid): the RPC prints a
// keychain transaction's keyId only under rx_kid_ok, a KeyId, so the flag
// is set only from tx_keyid's verdict. Setting it by hand, as a path that
// skipped the key id's recovery would, is 115.
sealed KeyId = tx_keyid;
var rx_kid_ok: KeyId;

fn tx_keyid(t: u64) -> KeyId {
    if t == 0 {
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    rx_kid_ok = tx_keyid(3);
    if rx_kid_ok == 1 {
        return 0;
    }
    rx_kid_ok = 1;
    return 0;
}
