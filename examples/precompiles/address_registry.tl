// TIP-1022 virtual address registry as a tl-ledger program: the
// state-changing surface of crates/precompiles/src/address_registry/
// {mod,dispatch}.rs in tempoxyz/tempo at 18679029 (T3+).
//
// Ops -> reference (mod.rs, dispatch.rs):
//   register_virtual_master   AddressRegistry::register_virtual_master (+ write_master)
//   get_master                getMaster: get_master(id), zero when unregistered
//   resolve_recipient         resolveRecipient: resolve_recipient (identity
//                             before T3; an unregistered virtual reverts)
//   resolve_virtual_address   resolveVirtualAddress: the master, zero when
//                             not virtual or unregistered
//   is_virtual_address        isVirtualAddress: TempoAddressExt::is_virtual
//   decode_virtual_address    decodeVirtualAddress: (is_virtual, masterId, userTag)
//   is_implicitly_approved    isImplicitlyApproved (T5+): the fixed list
//
// Layout: master[master_id] is RegistryData's master_address, the low 20
// bytes of the packed slot data[master_id] (Mapping<MasterId, RegistryData>
// at slot 0); its write stores the whole slot, the reserved bytes and the
// type tag zero. A master id is its 4 bytes read big-endian, so the bytes4
// mapping key (left-padded) is the u64's word. A zero master is an
// unregistered id, and registration is write-once (the guard once proves
// it).
//
// Conventions (as tip20.tl): sender is msg.sender; checks in the reference's
// order; the hash verdicts are extern.
//
// WITNESS: masterId is bytes [4:8] of keccak256(abi.encodePacked(sender,
// salt)), which the ledger cannot compute; the op takes it as master_id and
// checks it against the extern master_id_of with WitnessMismatch, a variant
// the reference never returns.
//
// The views write what the call returns to the ghost cells out_addr,
// out_bool, out_id and out_tag. What a virtual address is (0xfd x 10 in
// bytes 4..13), its masterId (bytes 0..3) and user tag (bytes 14..19), and
// are byte tests the ledger cannot state: they are extern (is_virtual,
// virt_id, virt_tag), from pc_reg.tl's host function.
//
// Left out: register_virtual_master_unchecked (test-utils only).

ledger address_registry;

const ZERO: address = 0;
// IMPLICIT_APPROVAL_LIST: the fee manager, the DEX and the channel reserve.
const FEE_MANAGER: address = 0xfeec000000000000000000000000000000000000;
const DEX: address = 0xdec0000000000000000000000000000000000000;
const RESERVE: address = 0x4d50500000000000000000000000000000000000;

state master: map[u64] address;

// TempoAddressExt::is_valid_master: not zero, not virtual, not TIP-20.
extern valid_master: map[address] bool;
// The registration hash keccak256(abi.encodePacked(sender, salt)): its first
// 4 bytes are zero (32-bit proof of work), and its bytes [4:8].
extern pow_ok: map[address][bytes32] bool;
extern master_id_of: map[address][bytes32] u64;
// TempoAddressExt::decode_virtual of an address: whether it is virtual, its
// masterId and its user tag (bytes 14..19 read big-endian).
extern is_virtual: map[address] bool;
extern virt_id: map[address] u64;
extern virt_tag: map[address] u64;
extern pre_t3: bool;

// What the views return.
state out_addr: address;
state out_bool: bool;
state out_id: u256;
state out_tag: u256;

guard valid: valid_master[sender] before master;
guard work: pow_ok[sender][salt] before master;
guard once: master[master_id] == 0 before master;

// A registration is permanent (the reference never clears or moves a
// masterId): register_virtual_master's ensures old(master[master_id]) == 0
// states it per op. (The step invariant 'master[k] == old(master[k]) when
// old(master[k]) != 0' is not provable yet: the checker does not discharge an
// address != in a keyed step invariant's when at the written key.)

// mod.rs:register_virtual_master: a valid master with a passing proof of
// work takes the free masterId its hash derives; only that record changes.
op register_virtual_master(sender: address, salt: bytes32, master_id: u64)
    modifies master[master_id]
    ensures master[master_id] == sender && old(master[master_id]) == 0
    ensures master_id == master_id_of[sender][salt]
    ensures valid_master[sender] && pow_ok[sender][salt]
    ensures read(master[master_id])
{
    require valid_master[sender] else InvalidMasterAddress;
    require pow_ok[sender][salt] else ProofOfWorkFailed;
    require master_id == master_id_of[sender][salt] else WitnessMismatch; // WITNESS
    require master[master_id] == 0 else MasterIdCollision;
    master[master_id] = sender;
}

// mod.rs:get_master: the stored master (zero when unregistered).
op get_master(master_id: u64)
    modifies out_addr
    ensures out_addr == master[master_id]
    ensures read(master[master_id])
{
    out_addr = master[master_id];
}

// mod.rs:resolve_recipient: unchanged before T3 and for non-virtual
// addresses; a virtual address resolves to its registered master.
op resolve_recipient(to: address)
    modifies out_addr
    ensures out_addr == to when pre_t3
    ensures out_addr == to when !pre_t3 && !is_virtual[to]
    ensures out_addr == master[virt_id[to]] when !pre_t3 && is_virtual[to]
    ensures read(master[virt_id[to]]) when !pre_t3 && is_virtual[to]
    // An unregistered virtual recipient never resolves (it reverts with
    // VirtualAddressUnregistered): no path completes in that pre-state.
    ensures 0 == 1 when !pre_t3 && is_virtual[to] && master[virt_id[to]] == ZERO
{
    if pre_t3 {
        out_addr = to;
    } else {
        if is_virtual[to] {
            require master[virt_id[to]] != ZERO else VirtualAddressUnregistered;
            out_addr = master[virt_id[to]];
        } else {
            out_addr = to;
        }
    }
}

// mod.rs:resolve_virtual_address: the master of a virtual address (zero if
// unregistered), zero for a non-virtual one.
op resolve_virtual_address(addr: address)
    modifies out_addr
    ensures out_addr == master[virt_id[addr]] when is_virtual[addr]
    ensures read(master[virt_id[addr]]) when is_virtual[addr]
    ensures out_addr == ZERO when !is_virtual[addr]
{
    if is_virtual[addr] {
        out_addr = master[virt_id[addr]];
    } else {
        out_addr = ZERO;
    }
}

// dispatch.rs isVirtualAddress: decode_virtual().is_some().
op is_virtual_address(addr: address)
    modifies out_bool
    ensures out_bool when is_virtual[addr]
    ensures !out_bool when !is_virtual[addr]
{
    if is_virtual[addr] {
        out_bool = true;
    } else {
        out_bool = false;
    }
}

// dispatch.rs decodeVirtualAddress: (true, masterId, userTag) for a virtual
// address, (false, 0, 0) otherwise.
op decode_virtual_address(addr: address)
    modifies out_bool, out_id, out_tag
    ensures out_bool && out_id == virt_id[addr] && out_tag == virt_tag[addr] when is_virtual[addr]
    ensures !out_bool && out_id == 0 && out_tag == 0 when !is_virtual[addr]
{
    if is_virtual[addr] {
        out_bool = true;
        out_id = virt_id[addr];
        out_tag = virt_tag[addr];
    } else {
        out_bool = false;
        out_id = 0;
        out_tag = 0;
    }
}

// mod.rs:is_implicitly_approved: membership of IMPLICIT_APPROVAL_LIST
// (fee manager, stablecoin DEX, channel reserve); the op exists from T5.
op is_implicitly_approved(addr: address)
    modifies out_bool
    ensures out_bool when addr == FEE_MANAGER
    ensures out_bool when addr == DEX
    ensures out_bool when addr == RESERVE
    ensures !out_bool when addr != FEE_MANAGER && addr != DEX && addr != RESERVE
{
    if addr == FEE_MANAGER {
        out_bool = true;
    } else if addr == DEX {
        out_bool = true;
    } else if addr == RESERVE {
        out_bool = true;
    } else {
        out_bool = false;
    }
}

// How the node runs it (gen0's node bindings, node/pc_lg_address_registry.tl):
// registerVirtualMaster(bytes32 salt) -> bytes4 over metered storage, the
// externs from pc_reg.tl's host function, MasterRegistered(bytes4 indexed
// masterId, address indexed masterAddress) after it; every view over
// metered storage, its address's externs from pc_reg.tl's np_reg_decode.
node checked;
node account np_a_fdc0;
node slot master = 0 field 12 20;
// Internal readers take a numeric master id and an out20 pointer, not ABI bytes4.
node read master;
node input valid_master;
node input pow_ok;
node input master_id_of;
node event register_virtual_master = 0xb5c59136d5edcbb78af73e696fa65a73a2856c847f832a8d7be05cff85629015 (master_id bytes4, sender);
node ghost out_addr;
node ghost out_bool;
node ghost out_id;
node ghost out_tag;
node input is_virtual;
node input virt_id;
node input virt_tag;
node fork_before pre_t3 = T3;
node abi_group PA_REG;
node abi register_virtual_master = 0x5c559d20 caller sender witness master_id = master_id_of mut host returns master_id bytes4;
node abi get_master = 0xd84ab166 arg master_id bytes4 returns out_addr;
node abi resolve_recipient = 0xfbea9d67 host np_reg_decode returns out_addr;
node abi resolve_virtual_address = 0xe2fc56ef host np_reg_decode returns out_addr;
node abi is_virtual_address = 0xd501235a host np_reg_decode returns out_bool;
node abi decode_virtual_address = 0xb35d6fb9 host np_reg_decode returns out_bool out_id bytes4 out_tag bytes6;
node abi is_implicitly_approved = 0xa8da6aa7 since T5 returns out_bool;
node revert InvalidMasterAddress = 0x8a3563c0;
node revert ProofOfWorkFailed = 0x981d64be;
node revert MasterIdCollision = 0xd36e8de2 (master master_id);
node revert VirtualAddressUnregistered = 0xda56842c;
