// hillclimb facts: a stated depth-0 footprint broken by a key read from
// state (roles[sender][role_admins[role]], tip20's grant_role shape):
// admission needs one prefetch round more than stated, and the stated
// cell list misses the role admin's cell. Expect two error[facts].
ledger facts_reject_depth;

state roles: map[address][bytes32] bool;
state role_admins: map[bytes32] bytes32;

op grant_role(sender: address, role: bytes32, account: address)
    facts {
        footprint depth 0: roles[sender][role_admins[role]], roles[account][role];
    }
{
    require roles[sender][role_admins[role]] else Unauthorized;
    roles[account][role] = true;
}
