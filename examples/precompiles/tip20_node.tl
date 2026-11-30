// TIP-20 token, node-bound (gen0): the selectors of Tempo's TIP20Token
// (crates/precompiles/src/tip20/{mod,dispatch,roles}.rs) that the node
// runs from this program, over the reference's storage layout of the
// called token (np_dispatch sets np_t20_a, the module's account, to it);
// node/pc_tip20.tl keeps the rest (node abi_group PA_TIP20 else
// np_tip20_rest) and the prelude every selector runs first (host
// np_t20_pre: the token's initialized check, then the selector's fork
// gate, as dispatch.rs). examples/tip20_core.tl is the model of the
// balance-moving surface the oracle checks; this program binds storage, so
// its cells are the reference's fields (tip20/mod.rs #[contract]):
//   slot 0 roles: Mapping<Address, Mapping<B256, bool>>
//   slot 1 role_admins: Mapping<B256, B256>
//   slot 6 quote_token: Address; slot 7 next_quote_token: Address (bytes
//          12..31, the transfer policy id beside it)
//   slot 8 total_supply, 9 balances, 10 allowances, 11 permit_nonces (T2+),
//   slot 12 paused: bool, 13 supply_cap, 15 global_reward_per_token
// Slice 1: the plain views, one metered SLOAD each (decimals and the role
// constants none), each returned as a full ABI word: a bool as its stored
// word != 0 (a stored 0x100 is true), an address as the word's low 20
// bytes, as the reference reads them.
// Slice 2: approve(spender, amount) (mod.rs approve): the allowance read,
// the keychain's spending step (AccountKeychain authorize_approve: the
// transaction key's limit spends what the new allowance adds, after its
// transient key and origin reads; two hook host steps, kc_old where the op
// keeps the old allowance and kc_new where it hands over the new one), the
// write, Approval(owner, spender, amount) and true; transferPolicyId()
// (TIP403Registry token_policy_id: T9+ the registry's record, before it
// slot 7's policy id; a metered host input of the abi).
// Slice 3: the calls of transfer, transferFrom, mint, burn and their memo
// forms (the abi's decoding; the reference's body stays the node's
// np_t20_transfer, np_t20_mint and np_t20_burn, each op's emit host).
// Slice 4: grantRole, revokeRole, renounceRole, setRoleAdmin (roles.rs),
// pause, unpause and setSupplyCap (mod.rs): the role checks, the writes and
// their events, with no hand-written body left; the role constants and
// role_admins are bytes32, so a role's admin keys roles directly, and their
// views return the ghost out_role.
// Slice 5: changeTransferPolicyId (mod.rs change_transfer_policy_id):
// DEFAULT_ADMIN_ROLE, a policy id from 2 below the registry's counter (the
// input policy_known, whose host reads it), the write (before T9 slot 7's
// bytes 4..11, from T9 the registry's record through a hook's host) and
// TransferPolicyUpdate(updater, newPolicyId).
// Slice 6: setNextQuoteToken (mod.rs set_next_quote_token):
// DEFAULT_ADMIN_ROLE, a quote token that is a deployed TIP-20 while this
// token is not pathUSD (the input quote_ok, whose host reads its account),
// a USD quote for a USD token (self_usd and quote_usd, whose hosts read the
// currency strings), the write of slot 7's bytes 12..31 through a hook's
// host and NextQuoteTokenSet(updater, nextQuoteToken).
// Slice 7: the reward views (rewards.rs, pre-T8 accrual included):
// optedInSupply (slot 16, a u128 read with from_word: Panic(0x11) above it),
// userRewardInfo(account) (the UserRewardInfo struct at slot 17: its three
// words read in order, the recipient as its word's low 20 bytes) and
// getPendingRewards(account) (the struct, then before T8 for a
// self-delegated holder with a balance the accrual balance * (global -
// own reward per token) / 1e18, checked; the result a u128, checked).
// Slice 8: the string views name(), symbol(), currency() and logoURI()
// (slots 2..5, Solidity strings: bytes_like.rs, a short one in its head,
// a long one's data words from keccak256(slot), each metered; a long
// length past u32 is Panic(0x11)), each returned as one ABI string; the
// prelude gates logoURI before T5.
ledger tip20_node;

const DECIMALS: u256 = 6;
// keccak256("PAUSE_ROLE"), "UNPAUSE_ROLE", "ISSUER_ROLE",
// "BURN_BLOCKED_ROLE", "BURN_AT_ROLE" (roles.rs, mod.rs)
const PAUSE_ROLE: bytes32 = 8869852433380650728159551495298996872176142317753676298730017449461910266989;
const UNPAUSE_ROLE: bytes32 = 17348906321488394533951696364807228209147389490132821613036366320581948970158;
const ISSUER_ROLE: bytes32 = 7827939756359045106484003464028499975400280143021696036101825111661675716898;
const BURN_BLOCKED_ROLE: bytes32 = 52484176552545237234391475310330438735944236775325080557236641740083958127790;
const BURN_AT_ROLE: bytes32 = 26218121730144811215848039491541554805459584461919609051829869396508267842087;
// 2^160: an address is a word's value below it
// DEFAULT_ADMIN_ROLE (roles.rs): the zero word
const DEFAULT_ADMIN_ROLE: bytes32 = 0;
// u128::MAX, the largest supply cap
const U128_MAX: u256 = 340282366920938463463374607431768211455;
const ADDR_MOD: u256 = 1461501637330902918203684832716283019655932542976;
// 2^224: slot 7's bytes 0..3 are its word's from it
const HI_MOD: u256 = 26959946667150639794667015087019630673637144422540572481103610249216;
const U256_MAX: u256 = 115792089237316195423570985008687907853269984665640564039457584007913129639935;
// ACC_PRECISION (rewards.rs)
const ACC_PRECISION: u256 = 1000000000000000000;

state roles: map[address][bytes32] u256;
state role_admins: map[bytes32] bytes32;
state quote_word: u256;
state next_quote_word: u256;
state total_supply: u256;
state balances: map[address] u256;
state allowances: map[address][address] u256;
state permit_nonces: map[address] u256;
state paused_word: u256;
state supply_cap: u256;
state global_reward_per_token: u256;
// the call's return word (a ghost, not storage)
state out: u256;
// approve's keychain step: the old allowance, then the new one (hook ghosts)
state kc_old: u256;
state kc_new: u256;
// a bytes32 view's word: a role constant or a role's admin role
state out_role: bytes32;
// the token's transfer policy id (TIP403Registry token_policy_id, a u64)
extern policy_id: u256;
// changeTransferPolicyId: whether a policy id is below the registry's
// policy id counter (a metered read of it), and the hook ghost whose write
// of an id writes the token's record in the registry (T9+)
extern policy_known: map[u64] bool;
state reg_pid: u256;
extern pre_t9: bool;
// setNextQuoteToken: whether the token is not pathUSD and the quote is a
// deployed TIP-20 (prefix, then a metered account read), whether this
// token's currency is "USD", whether the quote's is (metered string
// reads), and the hook ghost whose write of an address writes slot 7's
// bytes 12..31 (the next quote token; bytes 0..11 kept)
extern quote_ok: map[address] bool;
extern self_usd: bool;
extern quote_usd: map[address] bool;
state nq_set: address;
// rewards (slots 16, 17): opted_in_supply, and user_reward_info's words
state opted_in_supply: u256;
state uri_recipient: map[address] address;
state out_rcpt: address;
state uri_rpt: map[address] u256;
state uri_bal: map[address] u256;
// the token's strings at slots 2 + K (name 0, symbol 1, currency 2,
// logo_uri 3; their ids), read only by their views
state strings: map[u64] bytes32;
extern pre_t8: bool;
extern pre_t3: bool;

// Ledger properties (docs/PROPERTIES.md), proven by tlc check on this
// program, the one the node's module is generated from. The token's
// balances and total supply move only in examples/tip20_core.tl's ops
// (do_transfer, do_mint, do_burn: the node's np_t20_*_em steps call its
// generated module, which proves conserve and supply_bound over the same
// slots 8, 9 and 13); this program's ops never write them (supply_kept,
// balance_kept), so together the two keep sum(balances) == total_supply.
// set_supply_cap is the one op here that writes the cap: it may not drop
// it below the supply or past u128 (supply_bound, cap_bound).
invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balances) == total_supply;
invariant supply_kept: total_supply == old(total_supply);
invariant balance_kept[a: address]: balances[a] == old(balances[a]);

op balance_of(who: address) {
    out = balances[who];
}

op allowance_of(owner: address, spender: address) {
    out = allowances[owner][spender];
}

op get_total_supply() {
    out = total_supply;
}

op get_supply_cap() {
    out = supply_cap;
}

op is_paused() {
    if paused_word != 0 {
        out = 1;
    } else {
        out = 0;
    }
}

op decimals() {
    out = DECIMALS;
}

op quote_token() {
    let w = quote_word;
    out = w - (w / ADDR_MOD) * ADDR_MOD;
}

op next_quote_token() {
    let w = next_quote_word;
    out = w - (w / ADDR_MOD) * ADDR_MOD;
}

op nonces(who: address) {
    out = permit_nonces[who];
}

op has_role(account: address, role: bytes32) {
    if roles[account][role] != 0 {
        out = 1;
    } else {
        out = 0;
    }
}

op get_role_admin(role: bytes32) {
    out_role = role_admins[role];
}

op pause_role() {
    out_role = PAUSE_ROLE;
}

op unpause_role() {
    out_role = UNPAUSE_ROLE;
}

op issuer_role() {
    out_role = ISSUER_ROLE;
}

op burn_blocked_role() {
    out_role = BURN_BLOCKED_ROLE;
}

op burn_at_role() {
    out_role = BURN_AT_ROLE;
}

op get_global_reward_per_token() {
    out = global_reward_per_token;
}

op get_opted_in_supply() {
    out = opted_in_supply;
}

// userRewardInfo(account): the struct read whole (three words, in order);
// the recipient is its word's low 20 bytes (a field), the other two return
// as read
op user_reward_info(account: address) {
    out_rcpt = uri_recipient[account];
    let rpt = uri_rpt[account];
    let bal = uri_bal[account];
}

// getPendingRewards(account) (rewards.rs get_pending_rewards): the struct
// (recipient first), then from T8 the stored balance; before it, for a
// self-delegated holder with a balance, the accrual added, checked
op get_pending_rewards(account: address) {
    if uri_recipient[account] == account {
        let rpt = uri_rpt[account];
        let pending = uri_bal[account];
        if pre_t8 {
            let hb = balances[account];
            if hb != 0 {
                let g = global_reward_per_token;
                require g >= rpt else UnderOverflow;
                let delta = g - rpt;
                if delta >= 1 {
                    require hb <= U256_MAX / delta else UnderOverflow;
                    let accrued = (hb * delta) / ACC_PRECISION;
                    require pending <= U256_MAX - accrued else UnderOverflow;
                    require pending + accrued <= U128_MAX else UnderOverflow;
                    out = pending + accrued;
                } else {
                    require pending <= U128_MAX else UnderOverflow;
                    out = pending;
                }
            } else {
                require pending <= U128_MAX else UnderOverflow;
                out = pending;
            }
        } else {
            require pending <= U128_MAX else UnderOverflow;
            out = pending;
        }
    } else {
        let other_rpt = uri_rpt[account];
        let stored = uri_bal[account];
        require stored <= U128_MAX else UnderOverflow;
        out = stored;
    }
}

op approve(owner: address, spender: address, amount: u256)
    modifies allowances[owner][spender], kc_old, kc_new, out
    ensures allowances[owner][spender] == amount && kc_new == amount && kc_old == old(allowances[owner][spender])
{
    kc_old = allowances[owner][spender];
    kc_new = amount;
    allowances[owner][spender] = amount;
    out = 1;
}

op transfer_policy_id() {
    out = policy_id;
}

// transfer, transferWithMemo, transferFrom and transferFromWithMemo (kind
// 0..3: bit 0 the memo form, bit 1 the allowance form, whose spender is the
// caller (np_t20_c); the plain forms' from is it): the reference's transfer runs in
// the node's step after the op (np_t20_xfer_em: validate_transfer, the
// keychain or allowance spend, the receive policy, the move and its events)
op transfer(from: address, to: address, amount: u256, memo: bytes32, kind: u64)
    modifies out
{
    out = 1;
}

// mint and mintWithMemo (kind 0, 1): validate_mint and _mint in the node's
// step after the op (np_t20_mint_em)
op mint(sender: address, to: address, amount: u256, memo: bytes32, kind: u64) {
}

// burn and burnWithMemo (kind 0, 1) (mod.rs _burn): from T3 a paused token
// is ContractPaused (paused read as its word != 0), then the caller holds
// ISSUER_ROLE; the burn itself (_transfer to zero and the total supply)
// and its events in the node's step after the op (np_t20_burn_em)
op burn(sender: address, amount: u256, memo: bytes32, kind: u64)
    modifies out
{
    if !pre_t3 {
        require paused_word == 0 else Paused;
    }
    require roles[sender][ISSUER_ROLE] != 0 else Unauthorized;
    out = 0;
}

// burnBlocked(from, amount) and burnAt(from, amount) (kind 0, 1; mod.rs
// burn_blocked with check_protected, burn_at, T12+): burnBlocked from T3,
// burnAt always, reverts ContractPaused for a paused token, then the
// caller holds BURN_BLOCKED_ROLE or BURN_AT_ROLE; the protected-address
// check, burnBlocked's policy check (from must not be authorized as a
// sender) or burnAt's keychain spending step, the burn and its event in
// the node's step after the op (np_t20_bfrom_em)
op burn_from(sender: address, from: address, amount: u256, kind: u64) {
    if kind == 0 {
        if !pre_t3 {
            require paused_word == 0 else Paused;
        }
        require roles[sender][BURN_BLOCKED_ROLE] != 0 else Unauthorized;
    } else {
        require paused_word == 0 else Paused;
        require roles[sender][BURN_AT_ROLE] != 0 else Unauthorized;
    }
}

// grantRole(role, account) and revokeRole(role, account) (roles.rs
// grant_role, revoke_role; has 1 and 0): the caller holds the role's admin
// role (role_admins[role], then roles[caller][admin]); roles[account][role]
// = has; RoleMembershipUpdated(role, account, sender, has).
op set_role(sender: address, role: bytes32, account: address, has: u64)
    modifies roles[account][role]
    ensures roles[account][role] == has
{
    require roles[sender][role_admins[role]] != 0 else Unauthorized;
    roles[account][role] = has;
}

// renounceRole(role) (roles.rs renounce_role): the caller holds role;
// roles[caller][role] = 0; RoleMembershipUpdated(role, caller, caller, false).
op renounce_role(sender: address, role: bytes32)
    modifies roles[sender][role]
    ensures roles[sender][role] == 0
{
    require roles[sender][role] != 0 else Unauthorized;
    roles[sender][role] = 0;
}

// setRoleAdmin(role, adminRole) (roles.rs set_role_admin): the caller holds
// the role's current admin role; role_admins[role] = adminRole;
// RoleAdminUpdated(role, adminRole, sender).
op set_role_admin(sender: address, role: bytes32, admin_role: bytes32)
    modifies role_admins[role]
    ensures role_admins[role] == admin_role
{
    require roles[sender][role_admins[role]] != 0 else Unauthorized;
    role_admins[role] = admin_role;
}

// pause() and unpause() (mod.rs pause, unpause): PAUSE_ROLE or UNPAUSE_ROLE;
// paused = true or false (the whole word 1 or 0); PauseStateUpdate(updater,
// isPaused).
op pause(sender: address)
    modifies paused_word
    ensures paused_word == 1
{
    require roles[sender][PAUSE_ROLE] != 0 else Unauthorized;
    paused_word = 1;
}

op unpause(sender: address)
    modifies paused_word
    ensures paused_word == 0
{
    require roles[sender][UNPAUSE_ROLE] != 0 else Unauthorized;
    paused_word = 0;
}

// setSupplyCap(newSupplyCap) (mod.rs set_supply_cap): DEFAULT_ADMIN_ROLE; a
// cap below total_supply is InvalidSupplyCap, one past u128::MAX
// SupplyCapExceeded; supply_cap = cap; SupplyCapUpdate(updater, cap).
op set_supply_cap(sender: address, cap: u256)
    modifies supply_cap
    ensures supply_cap == cap
{
    require roles[sender][DEFAULT_ADMIN_ROLE] != 0 else Unauthorized;
    require cap >= total_supply else InvalidSupplyCap;
    require cap <= U128_MAX else SupplyCapExceeded;
    supply_cap = cap;
}

// changeTransferPolicyId(newPolicyId) (mod.rs change_transfer_policy_id):
// DEFAULT_ADMIN_ROLE; an id from 2 at or past the registry's policy id
// counter is InvalidTransferPolicyId (0 and 1, the built-in policies,
// always exist); before T9 the id is bytes 4..11 of slot 7 (next_quote's
// word, read and written back), from T9 the registry's token_policy record
// (TIP403Registry set_token_policy_id); TransferPolicyUpdate(updater, id).
op change_policy(sender: address, pid: u64)
    modifies next_quote_word, reg_pid
{
    require roles[sender][DEFAULT_ADMIN_ROLE] != 0 else Unauthorized;
    if pid >= 2 {
        require policy_known[pid] else InvalidPolicy;
    }
    if pre_t9 {
        // bytes 4..11 of the word become pid; bytes 0..3 (top) and the
        // next quote token's 12..31 stay. top + low never wraps (top is
        // at most 2^256 - 2^224, low below 2^224): the test is the
        // checker's bound, always true
        let w = next_quote_word;
        let low = (w - (w / ADDR_MOD) * ADDR_MOD) + pid * ADDR_MOD;
        let top = (w / HI_MOD) * HI_MOD;
        if top <= U256_MAX - low {
            next_quote_word = top + low;
        }
    } else {
        reg_pid = pid;
    }
}

// setNextQuoteToken(newQuoteToken) (mod.rs set_next_quote_token):
// DEFAULT_ADMIN_ROLE; pathUSD has no quote token and the new one must be a
// deployed TIP-20 (InvalidQuoteToken), a USD one when this token's
// currency is USD; next_quote_token = it (slot 7's bytes 12..31, read and
// written back by the hook's host); NextQuoteTokenSet(updater, token).
op set_next_quote(sender: address, q: address)
    modifies nq_set
    ensures nq_set == q
{
    require roles[sender][DEFAULT_ADMIN_ROLE] != 0 else Unauthorized;
    require quote_ok[q] else InvalidQuote;
    if self_usd {
        require quote_usd[q] else InvalidQuote;
    }
    nq_set = q;
}

node checked;
node account np_t20_a;
node slot roles = 0;
node slot role_admins = 1;
node slot quote_word = 6;
node slot next_quote_word = 7;
node slot total_supply = 8;
node slot balances = 9;
node slot allowances = 10;
node slot permit_nonces = 11;
node slot paused_word = 12;
node slot supply_cap = 13;
node slot global_reward_per_token = 15;
node slot opted_in_supply = 16 checked 16;
node slot uri_recipient = 17 field 12 20;
node ghost out_rcpt;
node slot uri_rpt = 17 word 1;
node slot uri_bal = 17 word 2;
node slot strings = 2 text;
node view text strings 0 = 0x06fdde03;
node view text strings 1 = 0x95d89b41;
node view text strings 2 = 0xe5a6b10f;
node view text strings 3 = 0x6bb38b28;
node fork_before pre_t8 = T8;
node revert UnderOverflow = panic 0x11;
node ghost out;
node ghost kc_old;
node ghost kc_new;
node ghost out_role;
node input policy_id u64;
node event approve = 0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925 (owner, spender) amount;
node ghost reg_pid;
node input policy_known host np_t20_pol_in metered;
node fork_before pre_t9 = T9;
node abi_group PA_TIP20 else np_tip20_rest host np_t20_pre;
node abi balance_of = 0x70a08231 returns out word;
node abi allowance_of = 0xdd62ed3e returns out word;
node abi get_total_supply = 0x18160ddd returns out word;
node abi get_supply_cap = 0x8f770ad0 returns out word;
node abi is_paused = 0x5c975abb returns out word;
node abi decimals = 0x313ce567 returns out word;
node abi quote_token = 0x217a4b70 returns out word;
node abi next_quote_token = 0x7d0819b7 returns out word;
node abi nonces = 0x7ecebe00 since T2 returns out word;
node abi has_role = 0xac4ab3fb returns out word;
node abi get_role_admin = 0x248a9ca3 returns out_role word;
node abi pause_role = 0x389ed267 returns out_role word;
node abi unpause_role = 0x309756fb returns out_role word;
node abi issuer_role = 0x82aefa24 returns out_role word;
node abi burn_blocked_role = 0x32ad9be8 returns out_role word;
node abi burn_at_role = 0xc6990381 since T12 returns out_role word;
node abi get_global_reward_per_token = 0x726ce324 returns out word;
node abi get_opted_in_supply = 0x8ef39dce returns out word;
node abi user_reward_info = 0x360b8ed9 returns out_rcpt uri_rpt(account) uri_bal(account);
node abi get_pending_rewards = 0xf6ed2017 returns out word;
node abi approve = 0x095ea7b3 caller owner mut returns out word;
node hook approve kc_old host np_t20_kc_old;
node hook approve kc_new host np_t20_kc_new;
node abi transfer_policy_id = 0x9c4bad29 host np_t20_pid_in returns out word;
node abi transfer = 0xa9059cbb caller from arg memo = 0 arg kind = 0 mut returns out word;
node abi transfer = 0x95777d59 caller from arg kind = 1 mut;
node abi transfer = 0x23b872dd arg memo = 0 arg kind = 2 mut returns out word;
node abi transfer = 0x929c2539 arg kind = 3 mut returns out word;
node emit transfer host np_t20_xfer_em;
node abi mint = 0x40c10f19 caller sender arg memo = 0 arg kind = 0 mut;
node abi mint = 0xe44f0b12 caller sender arg kind = 1 mut;
node emit mint host np_t20_mint_em;
node abi burn = 0x42966c68 caller sender arg memo = 0 arg kind = 0 mut;
node abi burn = 0x38f23b0b caller sender arg kind = 1 mut;
node emit burn host np_t20_burn_em;
node fork_before pre_t3 = T3;
node revert Paused = 0xab35696f;
node abi burn_from = 0xec0cf3dc caller sender arg kind = 0 mut;
node abi burn_from = 0x9803f216 caller sender arg kind = 1 since T12 mut;
node emit burn_from host np_t20_bfrom_em;
node revert Unauthorized = 0x82b42900;
node revert InvalidSupplyCap = 0xc0d76d92;
node revert SupplyCapExceeded = 0xf58f733a;
node abi set_role = 0x2f2ff15d caller sender arg has = 1 mut;
node abi set_role = 0xd547741f caller sender arg has = 0 mut;
node event set_role = 0x4811f35680ba814bed6b0b926a2949c8a1000f4f2443cfe9978745d46a251aec (role, account, sender) has;
node abi renounce_role = 0x8bb9c5bf caller sender mut;
node event renounce_role = 0x4811f35680ba814bed6b0b926a2949c8a1000f4f2443cfe9978745d46a251aec (role, sender, sender) 0;
node abi set_role_admin = 0x1e4e0091 caller sender mut;
node event set_role_admin = 0x70d85637458e639f63e6106179309eadde21dacce320d9549168d49d0a9d6982 (role, admin_role, sender);
node abi pause = 0x8456cb59 caller sender mut;
node event pause = 0xf79595a776ff71356be9e7ff196226a16d0f4d637ff39031256c0eafd7af6b5e (sender) 1;
node abi unpause = 0x3f4ba83a caller sender mut;
node event unpause = 0xf79595a776ff71356be9e7ff196226a16d0f4d637ff39031256c0eafd7af6b5e (sender) 0;
node abi set_supply_cap = 0xb6a3f59a caller sender mut;
node revert InvalidPolicy = 0x7b94a16b;
node abi change_policy = 0xfd5e9420 caller sender mut;
node hook change_policy reg_pid host np_t20_reg_pid;
node event change_policy = 0xa870ab07b4f8e8e92e8876245ea0ec666bc09ccf6814a1fb6a8e6984b1932cce (sender, pid);
node event set_supply_cap = 0x6d7e6630766134be7e051b11b8882e6f47926ddd2fd1268bebd168c30f055c4f (sender, cap);
node ghost nq_set;
node input quote_ok host np_t20_nq_in metered;
node input self_usd host np_t20_self_usd metered;
node input quote_usd host fe_usd_in metered;
node revert InvalidQuote = 0xd15b4fe2;
node abi set_next_quote = 0x4593223f caller sender mut;
node hook set_next_quote nq_set host np_t20_nq_wr;
node event set_next_quote = 0x509c22f85ddeb1f3a347c45d225acd96afb87104e38b781e22a9376f0842a83a (sender, q);
