// Proposed syntax (does not compile): docs/HILLCLIMB.md section 3.7.
// A ring between two processes, after Firedancer's mcache/fseq and flux's
// seqlock queue, with the conventions they keep by review as types.

// Pod: no padding, no pointers, every bit pattern valid; the layout hash
// goes into the ring's header and the type's identity (flux's
// type_hash_lock), so a layout change cannot be read by an old consumer.
pod TxRec { slot: u32, len: u16, kind: u16, sig: u64, fp0: u64, fp1: u64 }

// depth is a power of two (index = seq & mask, no division, no bounds
// check); the producer is linear (one writer: a plain store publishes,
// no lock xadd); credits bound a burst (no credit test in the hot loop).
ring AdmitRing: TxRec[1 << 16]
    producer admission linear
    consumer executor reliable
    consumer roots lappable;

// A consumer's read is a session: the bytes may be used only once the
// version re-check validated them.
session AdmitRead {
    -> Reading by ar_begin;
    Reading -> Valid by ar_check;
    Reading -> by ar_lapped;
    Valid: ar_rec;
    Valid -> by ar_done;
}

// Placement: each process pinned, no mutable line shared, 128-byte padding
// generated; the seccomp allowlist of each process comes from the typed
// syscalls its call graph can reach.
place admission on cores 0-3;
place executor on core 4;
place roots on cores 16-23;
