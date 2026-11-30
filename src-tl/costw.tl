// Instruction weights of tl-ledger's AARA resources in the node: what one
// unit of each column of aara.tl's vector (sload, sstore, keccak, log, ops)
// costs a generated op, in instructions (instructions:u). gen0 weights an
// op's vector by them for the @cost line its cost flag emits on P_<op>
// (gen0.tl g0_cost_attr; off by default). One storage access of a
// generated op runs gen0's glue (P_get or P_put, P_slot, the gas charge:
// W_OPS, aara.tl's ops column, one per access), the slot's lookup (W_SLOAD
// for a read, W_SSTORE for a write) and one slot-key hash per map level
// (W_KECCAK); each log a node event emits is W_LOG. Host code (node hooks,
// emit and input hosts) is outside the vector and so outside these.
//
// Where each number comes from (measured: instructions:u counted by
// perf_event_open over 100,000 to 200,000 calls, the loop's own count
// subtracted, on the Zen 4 class this tree targets, tl0c/target_zen4.tl;
// estimated: read off the code, not measured):
//
// W_SLOAD 300 (measured probe + estimated call): hd_sload
//   (node/handler.tl) finds the slot with hd_ent: exec/state.tl sx_sfind,
//   whose misses fill from the record table's probe, store/v3_rt.tl
//   v3t_sfind: 265 instructions a hit and 274 a miss (docs/engine/disk3.md,
//   "The probe's machine code": perf stat over 1M and 3M probes, the key's
//   own making subtracted), plus the key's word conversion (w_from_be of 32
//   bytes) and the calls, about 25.
// W_SSTORE 350 (estimated over W_SLOAD): hd_sstore and np_sstore find the
//   slot through the same hd_ent, so a write costs a read's lookup, plus
//   comparing the new word with the current one (w_eq) and, when it
//   changes, exec/state.tl sx_sto_write: one journal record (jr_push) and
//   two 32-byte word copies (w_copy), about 50 more. Writing the slot
//   back to the record table happens once a block at commit, not once per
//   SSTORE, so it is not in the weight.
// W_KECCAK 350 (measured memo hit + estimated packing): a map level's slot
//   key goes through node/handler.tl hd_map, whose memo (hd_mc_get) returns
//   a key seen before without hashing: 220 instructions a call measured on
//   a copy of hd_map and hd_mc_get, plus gen0's P_slot packing the key and
//   slot words (w_to_be, hd_u64_32), about 130. A key the memo misses also
//   runs keccak256 of its 64 bytes: 2,878 instructions on the AVX-512 code
//   (crypto/keccak_jit.tl keccak_use_jit, x86_jit.tl xjk_build) and 8,636
//   on the unrolled permutation (crypto/keccak_f.tl ct_keccak_f), measured
//   the same way. A block's keys repeat (docs/ARCHITECTURE.md, memoized
//   Keccak of slot keys), so the weight is the hit's; a budget over keys
//   the block has not touched is short by about 2,900 a hash.
// W_LOG 400 (estimated): gen0's P_log_<op> packs each topic and the data
//   word (w_to_be, 32 bytes each), np_emit (node/pc.tl) charges its gas,
//   and hd_lg_add (node/handler.tl) appends the record: a journal entry,
//   then copies of the address, the topics and the data (hd_copy), for a
//   transfer-like event of three topics and one data word.
// W_OPS 100 (estimated): per storage access, gen0's P_get or P_put in a
//   metered call: P_slot's branch on the state, np_sload or np_sstore's
//   gas checks (ev_use, np_cold_skip, np_warm) and the value's conversion
//   (w_to_be or w_from_be of 32 bytes).
const W_SLOAD = 300;
const W_SSTORE = 350;
const W_KECCAK = 350;
const W_LOG = 400;
const W_OPS = 100;
