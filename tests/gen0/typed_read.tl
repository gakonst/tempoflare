// Native fixture for the production gen0 read emitter: the real registry's
// key/value types and slot field. drive_typed_read.tl calls its emitted
// function; it does not reimplement that function in the test driver.
ledger typed_read;

state master: map[u64] address;
state out_addr: address;

op get_master(master_id: u64) {
    out_addr = master[master_id];
}

node account t_acct;
node slot master = 0 field 12 20;
node ghost out_addr;
node read master;
