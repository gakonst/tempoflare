// Proposed syntax (does not compile): docs/HILLCLIMB.md section 3.3 (AARA).
// tip403's create_policy_with_accounts loops over its accounts, so its
// bound is a function of the input's size, not a constant. The size bound
// is in the type (as commonware's codec takes a RangeCfg), so decoding
// rejects 257 accounts before allocating, and the LP below has a variable
// for |accounts|.

op create_policy_with_accounts(sender: address, admin: address,
                               requested_type: u64,
                               accounts: list[address; <= 256])
    // inferred: 7 + 1*|accounts| reads, 9 + 1*|accounts| writes
    cost sload 7 + |accounts|, sstore 9 + |accounts|
{
    for a in accounts {
        require !is_virtual[a] else VirtualAddressNotAllowed;
    }
    // ...
}

// How the bound is inferred. Each rule adds linear constraints over
// potential variables q (one vector per program point); the solver
// minimises the entry's potential; the checker verifies the solver's dual
// certificate with prover.tl (Fourier-Motzkin), so the solver is untrusted.
//
//   Σ; Γ ⊢ tick(c) : unit | q + c -> q
//   Σ; Γ ⊢ e1 : τ1 | q -> p     Σ; Γ, x: τ1 ⊢ e2 : τ2 | p -> q'
//   -------------------------------------------------------------- let
//   Σ; Γ ⊢ let x = e1; e2 : τ2 | q -> q'
//
//   xs : list[T; <= N]^(r)     Σ; Γ, a: T ⊢ e : unit | p -> p
//   ---------------------------------------------------------- for
//   Σ; Γ ⊢ for a in xs { e } : unit | q + r -> q     with  r >= p   (per element)
//
// The entry check at admission is then one comparison of the bound,
// evaluated at the decoded |accounts|, against the gas limit.
