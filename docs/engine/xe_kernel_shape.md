# The xe kernel's transaction shape: what one TIP-20 transfer reads, writes and checks

Status: X-M0 (2026-11-28), derived from source at 5ba9c7b; the transferWithMemo section from source at 81f8824 (node/handler_ft.tl's lanes and node/handler.tl's hd_aa around them; the generated precompiles they mirror). This becomes a section of docs/EXEC_ENGINE.md. Kernel: src-tl/xe/xe_kern.tl; microbenchmark and check: src-tl/xe/drivers/xe_kernbench.tl, scripts/engine/xe_kern.sh.

## The shape

txgen's tip20 preset (and drivers/node_load.tl kind 8): a 0x76 transaction, T12 or later, outside zones, on the expiring nonce (nonce key 2^256 - 1, valid_before = now + window), signed by the sender's own secp256k1 key (no keychain signature, no key authorization, no authorization list, no access list), no fee payer (the payer is the sender), the fee token named in the transaction (pathUSD, 0x20c0000000000000000000000000000000000000), and exactly one call: transfer(to, amount) (selector 0xa9059cbb, 68 bytes of calldata, value 0) into a TIP-20 (pathUSD or AlphaUSD in node-build/bench.sh). hd_ft_admit's conditions (handler_ft.tl:54) are exactly these; anything else runs the generic handler.

Fixed addresses: FeeManager 0xfeec000000000000000000000000000000000000, NonceManager 0x4e4f4e4345000000000000000000000000000000, TIP403Registry 0x403c000000000000000000000000000000000000, AccountKeychain 0xaaaaaaaa00000000000000000000000000000000.

## Slot keys

pad(a) is the 20-byte address left-padded to 32 bytes, u(n) a number as 32 big-endian bytes. A mapping slot is keccak256(key . u(slot)).

| slot | account | key derivation | value |
|---|---|---|---|
| balances[holder] | the token | keccak256(pad(holder) . u(9)) | u256 |
| currency | the fee token | u(4) | short string, "USD" (0x555344 . zeros . 0x06) |
| paused | the token | u(12) | bool |
| slot 7 (next_quote_token, transfer_policy_id at bytes 4..11) | the token | u(7) | packed |
| token_transfer_policies[token] | TIP403Registry | keccak256(pad(token) . u(4)) | packed: policy_id bytes 24..31, is_set byte 23 |
| receive_policies[to] | TIP403Registry | keccak256(pad(to) . u(3)) | packed: has policy at byte 31 |
| validator_tokens[coinbase] | FeeManager | keccak256(pad(coinbase) . u(0)) | address (zero = pathUSD) |
| user_tokens[user] | FeeManager | keccak256(pad(user) . u(1)) | only read when the transaction names no fee token: never in this shape |
| collected_fees[coinbase][token] | FeeManager | keccak256(pad(token) . keccak256(pad(coinbase) . u(2))) | u256 |
| expiring_nonce_seen[h] | NonceManager | keccak256(h . u(1)) | u64 expiry (valid_before), 0 absent |
| expiring_nonce_ring[i] | NonceManager | keccak256(u(i) . u(2)) | 32-byte hash, 0 empty |
| expiring_nonce_ring_ptr | NonceManager | u(3) | u32 |
| the transaction key (transient) | AccountKeychain | u(4), TLOAD | 0 in this shape |

h, the replay hash, is keccak256(0x76 . rlp(the signing payload's fields) . sender) (handler.tl:2718, handler_ft.tl hd_ftk_hh). The sender, recipient and fee manager's balance slots differ by holder only, not by token: one keccak per account serves every token.

## Order of reads, writes and checks (hd_aa with the lanes)

Each step names the outcome of a failing check: reject (the transaction is invalid: not included, nothing written), revert (included: nonce marked, fee charged, the call's writes and logs undone, status 0) or generic (the kernel's XE_SLOW: nothing written, the generic handler runs it from the start and decides).

1. Validity, no state: max priority fee > max fee, or max fee < base fee: reject (inv 1). Gas limit > the block's (inv 2) or > 30,000,000 (inv 21): reject. valid_after > now (inv 3), now >= valid_before (inv 4): reject. Intrinsic gas = 21,000 + signature gas (0 for secp256k1, 5,000 P256, more for WebAuthn) + 4 per calldata token (zero byte 1 token, other 4) + 13,000 (EXPIRING_NONCE_GAS); gas limit below it or below the EIP-7623 floor (21,000 + 10 per token): reject (inv 10).
2. Fee token and fee check (hd_ftf_resolve): the named token must be a TIP-20 whose currency (slot 4) is USD, else generic (inv 13 there for a non-TIP-20). max_fee = ceil(gas_limit x max_fee_per_gas / 1e12) in token units; reads balances[payer] in the fee token; below max_fee: reject (inv 31).
3. EIP-3607: a sender with code (other than a delegation): reject (inv 14). The kernel leaves accounts with code to the generic path (XF_SLOW).
4. The expiring nonce (hd_ftn_mark, check_and_mark_expiring_nonce), in this order: read ring_ptr (must fit a u32 word, else reject); valid_before in (now, now + 300] (MAX_EXPIRY_SECS from T11), else reject; read seen[h]: > now, reject (replay); read ring[ptr]: if nonzero (old), read seen[old]: > now, reject (the ring is full). Any rejection here is inv 17 with nothing written. Then the writes: seen[old] = 0 (when old != 0), ring[ptr] = h, seen[h] = valid_before, ring_ptr = ptr + 1, wrapping at 3,000,000. (A stored word that does not fit u64 is also a rejection; the kernel's cells are u64, so it cannot arise.)
5. Fee collection, before the call (hd_ftf_pre): coll = ceil(gas_limit x price / 1e12), price = min(max fee, base fee + priority fee). Reads validator_tokens[coinbase] (must be the fee token, zero meaning pathUSD, else generic: no AMM route), the registry's token_transfer_policies[fee token] (unbound), the fee token's slot 7 (policy 1, allow all; is_authorized_as then reads nothing), paused (set: reject, FeeTokenPaused, inv 19), currency again (warm). balances[payer] -= coll (below coll: reject, unreachable after step 2), balances[FeeManager] += coll. The payer's balance slot joins the transaction's TIP-1060 non-creditable set (transaction-local, no state).
6. The call transfer(to, amount) (hd_ftt_call), gas metered from gas_limit - intrinsic: input 90; the token account's is_initialized read (warm, 100; uninitialized: revert, generic); paused (slot 12; set: revert Paused, generic); token_transfer_policies[token] (bound: generic); slot 7 (not policy 1: generic); TLOAD of the keychain's transaction key (100; nonzero: an access key spends from its limit, generic); receive_policies[to] (set: generic); then _transfer: balances[from] (below amount: revert InsufficientBalance; becoming 0 from nonzero: a TIP-1060 credit, generic), SSTORE; balances[to] (overflow past 2^256: revert Panic(0x11), generic; 0 to nonzero: a TIP-1060 credit, generic), SSTORE; the Transfer(from, to, amount) log. Recipients the lane refuses before any read (generic): a dirty address word, zero, a TIP-20 address, a virtual address (TIP-1022), the receive-policy guard, the sender itself. Not enough gas left for any step (cold SLOAD 2,100 + SSTORE stipend 2,300 + 1 of margin): generic (it meters the out-of-gas).
7. Gas used = intrinsic + the call's gas; the refund is capped at gas used (T7+: quotient 1) and is 0 on every path the kernel runs; at least the floor.
8. Fee settlement (hd_ftf_post): actual = ceil(used x price / 1e12) <= coll; refund = coll - actual: balances[FeeManager] -= refund (no write on underflow, impossible here), balances[payer] += refund; reads validator_tokens[coinbase] again; collected_fees[coinbase][fee token] += actual (same token: no swap). The fee log Transfer(payer, FeeManager, actual) is emitted on success and on revert.

Net state change of an included transaction: balances[payer] in the fee token -= actual (and -= amount when the token is the fee token and the call succeeded); balances[from] in the token -= amount and balances[to] += amount (success only); balances[FeeManager] in the fee token += actual; collected_fees[coinbase][fee token] += actual; the four nonce writes of step 4. Distinct slots written: 8 when the token is the fee token, 9 otherwise; three of them (FeeManager's balance, collected_fees, ring_ptr) are the same every transaction of a block and coalesce to one write per block.

Distinct slots read per transaction that vary: balances[payer], balances[from] (the same slot when the token is the fee token), balances[to], receive_policies[to], seen[h], ring[ptr], seen[old]. Every other read is constant across a block (the tokens' config slots, the registry bindings, validator_tokens[coinbase], ring_ptr's slot, the FeeManager's balance and collected fees).

## Gas

The call's gas with the warm set the lanes leave (handler_ft.tl hd_ftt_call; T7+ SSTORE table: clean nonzero 2,900, dirty or unchanged 100, 0 -> x 5,100 never on this path):

| case | call gas | used, txgen calldata (146 tokens: intrinsic 34,584) |
|---|---|---|
| transfer in the fee token, success | 90 + 100 + 3 x 100 (config warm from the fee lane) + 100 (TLOAD) + 2,100 (receive policy) + 100 (balances[from] warm) + 100 (dirty SSTORE) + 2,100 + 2,900 (balances[to]) + 1,756 (LOG3, 32 data bytes) = 9,646 | 44,230 |
| transfer in another token, success | 90 + 100 + 3 x 2,100 + 100 + 2,100 + 2,100 + 2,900 + 2,100 + 2,900 + 1,756 = 20,446 | 55,030 |
| InsufficientBalance, fee token | 2,790 (to and including the balances[from] read) | 37,374 |
| InsufficientBalance, other token | 90 + 100 + 3 x 2,100 + 100 + 2,100 + 2,100 = 10,790 | 45,374 |
| amount 0 | each SSTORE 100 (unchanged) | |

The revert rows are the generic path's gas to its failing check (tempo_precompile_call's np_gas_used: the gas spent, the rest returned); the kernel's check pins them (groups 3 and 17), but they have not been compared with a Rust receipt. (This table said 8,790 for the other-token revert until the memo work; the kernel always computed 10,790, the sum above.)

## Receipt, logs and bloom

Status 1 (success) or 0 (revert), cumulative gas used, logs in order: on success Transfer(from, to, amount) by the token (address, topics [0xddf252ad...b3ef, pad(from), pad(to)], data u(amount)), then the fee log Transfer(payer, FeeManager, actual) by the fee token (hd_logs_build appends it after the call's logs); on revert the fee log only. Bloom: keccak256 of each log's address (20 bytes) and each topic (32 bytes), three 11-bit indices from the hash's first six bytes: the token, the topic, pad(from), pad(to), the fee token, pad(payer), pad(FeeManager). All but pad(from)/pad(to)/pad(payer) are constants; those three are per account and can be cached with the account.

## transferWithMemo

txgen's public-mix sends transferWithMemo as its most common transaction (template public_transfer_memo, 40 of the mix's 65 transfer weights): the same 0x76 transaction as public_transfer (from a random user, gas limit 300,000, fee token pathUSD named, expiring nonce with a drawn 64-bit nonce, valid for 25 s, one call into pathUSD or AlphaUSD, amount 1, a recipient from the funded bloat holders) with the call transferWithMemo(to, amount, memo), memo random_bytes: 32. So every field of the shape above holds, and only the call differs:

- Selector 0x95777d59, calldata 100 bytes: the selector, the address word, the amount word, the memo word (bytes32, any value; nothing checks it). The generic dispatcher takes 100 or more bytes (np_need(n, 3), node/pc_lg_tip20_node.tl:1722); the kernel's shape is exactly 100, as transfer's is exactly 68 (hd_ft_admit, node/handler_ft.tl:54, refuses everything but transfer, so every memo transfer the lanes see runs the generic handler; the builder's xe admits it, src-tl/xe/xe_nb.tl, docs/engine/xe_m1.md).
- The call (node/pc_lg_tip20_node.tl:1722, the same tlg_tip20_node_transfer and np_t20_xfer_em as transfer, with the form word's memo bit set): np_t20_xfer_em (node/pc_tip20.tl:1023) runs np_t20_transfer with hm = 1 (pc_tip20.tl:566): the same validate_transfer (np_t20_validate_k: recipient, paused, policies, the keychain's TLOAD, the receive policy), the same _transfer (np_t20_move: the two balances, Transfer(from, to, amount)), then np_t20_xfer_tail (pc_tip20.tl:600) emits TransferWithMemo(from, to, amount, memo) (np_t20_ev_memo, pc_tip20.tl:338) after Transfer. Slots read and written, their order, warm marks and every failure (reject, revert, generic) are transfer's. The output is empty (np_out_len 0) where transfer returns true: neither reaches the receipt or the gas.
- Gas: the input costs 4 words, not 3 (np_input_cost, node/pc.tl:604: ceil(100 / 32) x 30 = 120, 30 more), charged first, so it is in every row including the reverts; on success TransferWithMemo is a LOG4 with 32 data bytes (np_emit, pc.tl:524: 375 + 4 x 375 + 8 x 32 = 2,131). The memo word's calldata tokens join the intrinsic gas (32 bytes: 32 + 3 per nonzero byte, so 128 when all are nonzero; each zero byte 3 fewer). The EIP-7623 floor cannot bind: intrinsic 34,000 + 4 x tokens exceeds 21,000 + 10 x tokens below 2,166 tokens, and 100 bytes are at most 400.

| case | call gas | used, the check's calldata (274 tokens: intrinsic 35,096) | used, public-mix (271 tokens: intrinsic 35,084) |
|---|---|---|---|
| fee token, success | 9,646 + 30 + 2,131 = 11,807 | 46,903 | 46,891 |
| other token, success | 20,446 + 30 + 2,131 = 22,607 | 57,703 | 57,691 |
| InsufficientBalance, fee token | 2,790 + 30 = 2,820 | 37,916 | 37,904 |
| InsufficientBalance, other token | 10,790 + 30 = 10,820 | 45,916 | 45,904 |

Against a transfer of the same amount to the same recipient a memo transfer costs 2,161 more in the call and 4 x (32 + 3 x nonzero memo bytes) more intrinsic: 2,673 with a random memo (scripts/storage/mixw.py's estimate for public_transfer_memo was 1,200 more).

- Logs, on success: Transfer(from, to, amount) by the token (as transfer's), then TransferWithMemo by the token (topics [0x57bc7354aa85aed339e000bccffabbc529466af35f0772c8f8ee1145927de7f0, pad(from), pad(to), memo], data u(amount)), then the fee log Transfer(payer, FeeManager, actual) by the fee token. On revert the fee log only, as transfer's. Bloom inputs: transfer's, plus the TransferWithMemo topic (a constant) and the memo word (new every transaction: 3 more bits from its keccak, which nothing can cache).
- Checked against the tl node's generic handler: scripts/node-build/bench.sh with ACCOUNTS=2000 PER=4 FEED=1500 VALID=25 TXG=1 ZMIX="0 1 0 0" CHECK=1 signs 8,000 transferWithMemo transactions of this shape (the fee token pathUSD, the token pathUSD or AlphaUSD by signing group); the builder runs them on the generic path (its lanes refuse memo transfers) and an HD_FT=0 validator imports the chain (all_ok=1). Each block's gas is the sum over its transactions of 34,000 + 4 x calldata tokens + the success row's call gas, exactly, at two token splits (SIGNERS=5: 3 pathUSD to 2 AlphaUSD, 407,058,584 gas; SIGNERS=2: 1 to 1, 415,716,764), so both success rows hold; the same run without ZMIX matches transfer's rows (388,378,280). No transaction there reverts: the revert rows rest on the input cost being charged first (tlg_tip20_node_abi's np_use(np_input_cost(n)), node/pc_lg_tip20_node.tl:1243).
- What the kernel needs: the call's kind in the record (word 8's admission flags, their bits 4-7 as in XR's flags: XE_K_TRANSFER 1, XE_K_MEMO 2, 0 read as transfer; any other kind or admission flag is still XE_SLOW), and the memo's tokens in the record's intrinsic gas and floor. It does not need the memo's bytes: no state depends on them. The receipt builder takes them from the raw transaction (calldata bytes 68..100) for the TransferWithMemo log and the bloom.

## What the kernel does with it (src-tl/xe/xe_kern.tl)

- State is struct-of-arrays in one shared mapping (327 MiB, 156 2 MiB pages): per-token u128 balance columns by account index, an account flags byte (XF_POLICY: a receive policy; XF_SLOW: code, precompile, TIP-20, FeeManager, reserved or virtual address, retired root key; XF_WIDE: a balance of 2^128 or more), the ring as 3,000,000 x 32 bytes, the seen map as 2^23 8-byte cells (linear probing, backward-shift deletion; a cell keeps 42 bits of the hash and the ring slot that holds all of it, so a lookup compares the full 32 bytes through the ring) and its expiries as a 3,000,000 x 8-byte column by ring slot (read only for the replay check and at eviction; a hash in two ring slots has one cell naming the newest), and a misc page (ring_ptr, the block's time, base fee and gas limit, the FeeManager's index, per-token config bits, collected fees).
- Per-token config bits are the block's constant reads, decided once per block outside the kernel: XC_PLAIN (initialized, not paused, unbound, policy 1) for step 6, XC_FEE (USD, not paused, unbound, policy 1, and validator_tokens[coinbase] names it) for steps 2 and 5. A transaction that changes any of those slots runs generically and must refresh them.
- The kernel does steps 1-8's checks first, reading only, and writes only once the outcome is known: a rejected or generic transaction leaves the state untouched, so no journal is needed. Outcomes: XE_OK, XE_REVERT, six reject codes, XE_SLOW. Balances use a two-limb (u128) fast path; a carry out of 128 bits or an XF_WIDE account is XE_SLOW.
- No keccak: account indices, balance columns, intrinsic gas and the replay hash come from admission's decoded record (XR, src-tl/xe/xe_rec.tl, 256 bytes: lines 0-2 read, in place in admission's pool slab; a block is a u32 ref array into it), whose kind (XR_K_MEMO) marks a transferWithMemo (the call's gas only; the state logic is transfer's); each transaction's status | gas << 8 goes to an 8-byte result cell per block position, never into the record. The write set is per transaction: a 32-byte XW_BAL entry (token, index, new value) per balance written, and an XW_NONCE entry (ring slot, expiry, evicted flag) followed by the new hash and the evicted one; the FeeManager's balance, collected_fees and ring_ptr are written once per block by xe_close.

## Keccak still needed per transaction (scripts/engine/xe_kern.sh bench=keccak)

The kernel needs none. Downstream: the replay hash and transaction hash (admission, about 2 permutations each); the 64-byte mapping keys for the root engine: seen[h] (new every transaction: cannot be cached), seen[old] (computable when h was inserted: cacheable beside the ring slot), ring[ptr] (a function of ptr: precomputable or hashed 64 at a time, as hd_ftk_ring does), balances[from] and balances[to] (per account: cacheable with the account); and the secure-trie paths keccak256(slot key) of each written slot (6 per transaction, the root engine's). Hand measurements (direction only) are in the parent's report; the bench box numbers replace them.
