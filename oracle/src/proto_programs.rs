//! The programs beyond TIP-20 behind the wire protocol (docs/ARCHITECTURE.md, Oracle,
//! NEW's program word): examples/fees.tl against TipFeeManager (src/fees.rs)
//! and examples/precompiles/{tip403_registry,nonce,validator_config}.tl
//! against TIP403Registry, NonceManager and ValidatorConfig
//! (src/precompiles/). proto::Server hands every request after such a NEW to
//! an Alt. Sessions are drawn by the tl0 live driver
//! (src-tl/oracle/gen_<program>.tl).

use crate::meta::Program;
use crate::word::U256 as TlU256;
use alloy_primitives::{Address, U256};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::TIP_FEE_MANAGER_ADDRESS;

use crate::full::tl_to_addr;
use crate::proto::{
    CELLS, EDIT, ENV, EXTERNS, EXTERNS2, Frame, NEW, OK, OP, REVERT, TIME, UNIVERSE, WITNESS, name, unname,
};
use crate::{addr_to_tl, fees, from_tl, precompiles, to_tl};

/// NEW's program names; tip20 is the default when NEW has no program word.
pub const PROGRAMS: [&str; 18] = [
    "tip20",
    "fee_manager",
    "tip403_registry",
    "nonce",
    "validator_config",
    "stablecoin_dex",
    "account_keychain",
    "tip20_factory",
    "address_registry",
    "receive_policy_guard",
    "configurable_account",
    "current_committee",
    "zone_factory",
    "validator_config_v2",
    "storage_credits",
    "tip20_channel_reserve",
    "signature_verifier",
    "zone_verifier",
];

type Cell = (u8, TlU256, TlU256);

pub enum Alt {
    Fees {
        prog: Program,
        u: fees::FeeUniverse,
        rf: Box<fees::FeeRef>,
    },
    Pre {
        program: &'static str,
        prog: Program,
        h: Box<dyn precompiles::Harness>,
        ext_keys: Vec<(u8, TlU256, TlU256)>,
    },
}

/// A program's WITNESS parameters: (op, param, state, key param) — the
/// argument the reference fills with its own value of state[key param]
/// (a scalar when None). The programs mark these "// WITNESS".
const WITNESSES: [(&str, &str, usize, &str, Option<usize>); 1] = [
    ("nonce", "check_and_mark_expiring_nonce", 2, "expiring_nonce_ring_ptr", None),
];

fn res(r: Result<(), String>) -> Frame {
    match r {
        Ok(()) => Frame::new(OK, vec![]),
        Err(e) => Frame::new(REVERT, vec![name(&e)]),
    }
}

fn small(w: TlU256) -> Result<u64, String> {
    if w.0[1] | w.0[2] | w.0[3] != 0 { Err("number above 2^64".into()) } else { Ok(w.0[0]) }
}

impl Alt {
    /// NEW for a program other than tip20: the Alt and NEW's reply words
    /// (the program's own address, 0 for the precompile programs whose
    /// address no state keys, then every address of the universe).
    pub fn new(program: &str, fork: TempoHardfork, actors: usize, seed: u64) -> Result<(Alt, Vec<TlU256>), String> {
        match program {
            "fee_manager" => {
                let prog = fees::load_fees();
                let (u, rf) = fees::universe(fork, actors);
                let mut out = vec![addr_to_tl(TIP_FEE_MANAGER_ADDRESS)];
                out.extend(u.addrs.iter().map(|a| addr_to_tl(*a)));
                Ok((Alt::Fees { prog, u, rf: Box::new(rf) }, out))
            }
            p => {
                let program =
                    *precompiles::PROGRAMS.iter().find(|x| **x == p).ok_or_else(|| format!("no program {p}"))?;
                if fork != precompiles::FORK {
                    return Err(format!("{program} models T15 only"));
                }
                let prog = precompiles::load(program);
                let h = precompiles::harness(program, seed);
                let ext_keys = precompiles::extern_keys(&prog, h.universe());
                let mut out = vec![h.token()];
                out.extend(h.universe().addrs.iter().map(|a| addr_to_tl(a.0)));
                Ok((Alt::Pre { program, prog, h, ext_keys }, out))
            }
        }
    }

    pub fn prog(&self) -> &Program {
        match self {
            Alt::Fees { prog, .. } | Alt::Pre { prog, .. } => prog,
        }
    }

    /// Every compared cell of the program over its universe (the genesis
    /// CELLS list), and for fees.tl its ghost cells (loaded once, never
    /// compared).
    pub fn cell_lists(&self) -> (Vec<Cell>, Vec<Cell>) {
        match self {
            Alt::Fees { prog, u, .. } => fees::cell_lists(prog, u),
            Alt::Pre { prog, h, .. } => (precompiles::cell_list(prog, h.universe()), vec![]),
        }
    }

    fn read(&mut self, cells: &[Cell]) -> Vec<TlU256> {
        match self {
            Alt::Fees { prog, u, rf, .. } => {
                // Ghosts: token_supply is every balance the universe holds
                // (the fee manager's included); fee_escrow is 0 between
                // transactions. Compared cells come from the reference.
                let (cmp, _) = fees::cell_lists(prog, u);
                let real: Vec<Cell> = cells
                    .iter()
                    .copied()
                    .filter(|c| !fees::GHOSTS.contains(&prog.states[c.0 as usize].name.as_str()))
                    .collect();
                let vals = rf.snapshot(prog, &real);
                let mut supply = || {
                    let (b, f) = (prog.state("balance").unwrap() as u8, prog.state("fm_balance").unwrap() as u8);
                    let held: Vec<Cell> = cmp.iter().copied().filter(|c| c.0 == b || c.0 == f).collect();
                    let mut sum = U256::ZERO;
                    for v in rf.snapshot(prog, &held) {
                        sum += from_tl(v);
                    }
                    to_tl(sum)
                };
                let mut it = vals.into_iter();
                let mut out = Vec::with_capacity(cells.len());
                let mut sup = None;
                for c in cells {
                    let n = prog.states[c.0 as usize].name.as_str();
                    out.push(match n {
                        "token_supply" => {
                            if sup.is_none() {
                                sup = Some(supply());
                            }
                            sup.unwrap()
                        }
                        _ if fees::GHOSTS.contains(&n) => TlU256::ZERO,
                        _ => it.next().expect("snapshot length"),
                    });
                }
                out
            }
            Alt::Pre { prog, h, .. } => h.read(prog, cells),
        }
    }

    /// Every extern cell: (state, k0, k1, value). opw: the coming OP's
    /// words, for externs priced on its arguments (fees.tl).
    fn externs(&mut self, opw: &[TlU256]) -> Result<Vec<(u8, TlU256, TlU256, TlU256)>, String> {
        match self {
            Alt::Fees { prog, u, rf, .. } => {
                let price = match opw.first() {
                    Some(n) => {
                        let op = unname(*n);
                        let i = prog.op(&op).ok_or_else(|| format!("no op {op}"))?;
                        let np = prog.ops[i].params.len();
                        if opw.len() < np + 1 {
                            return Err(format!("{op} takes {np} args"));
                        }
                        rf.price(&op, &opw[1..np + 1])
                    }
                    None => fees::Price::default(),
                };
                Ok(rf.externs(prog, u, &price))
            }
            Alt::Pre { prog, h, ext_keys, .. } => {
                let vals = h.externs_op(prog, ext_keys, opw);
                Ok(ext_keys.iter().zip(vals).map(|(k, v)| (k.0, k.1, k.2, v)).collect())
            }
        }
    }

    /// WITNESS: the OP's words with every WITNESS argument replaced by the
    /// reference's value.
    fn witness(&mut self, w: &[TlU256]) -> Result<Vec<TlU256>, String> {
        let op = unname(*w.first().ok_or("WITNESS takes an OP's words")?);
        let mut out = w.to_vec();
        if let Alt::Pre { program, prog, h, .. } = self {
            let i = prog.op(&op).ok_or_else(|| format!("no op {op}"))?;
            if w.len() != prog.ops[i].params.len() + 1 {
                return Err(format!("{op} takes {} args", prog.ops[i].params.len()));
            }
            for (p, o, param, state, key) in WITNESSES {
                if p == *program && o == op {
                    let s = prog.state(state).expect("witness state") as u8;
                    let k = key.map(|k| w[1 + k]).unwrap_or(TlU256::ZERO);
                    out[1 + param] = h.read(prog, &[(s, k, TlU256::ZERO)])[0];
                }
            }
            h.witness(prog, &prog.ops[i].name.clone(), &mut out[1..]);
        }
        Ok(out)
    }

    pub fn serve(&mut self, req: &Frame, cells: &mut Vec<Cell>) -> Result<Frame, String> {
        let w = &req.words;
        match req.tag {
            OP => {
                let op_name = unname(*w.first().ok_or("OP takes a name")?);
                let prog = self.prog();
                let op = prog.op(&op_name).ok_or_else(|| format!("no op {op_name}"))?;
                // The op's whole name (a name word holds its first 32 bytes).
                let op_name = prog.ops[op].name.clone();
                let np = prog.ops[op].params.len();
                if w.len() < np + 1 {
                    return Err(format!("{op_name} takes {np} args"));
                }
                let args = &w[1..np + 1];
                Ok(res(match self {
                    Alt::Fees { rf, .. } => {
                        // Context word after the arguments: the block's
                        // beneficiary (collect_fee_pre_tx resolves the
                        // validator token from it).
                        let beneficiary = w.get(np + 1).map(|b| tl_to_addr(*b)).unwrap_or(Address::ZERO);
                        rf.op(&op_name, args, beneficiary)
                    }
                    // Words after the arguments: an array argument's
                    // elements after its first (the program's last
                    // parameter, src-tl/oracle/replay.tl's encoding).
                    Alt::Pre { h, .. } => h.call(&op_name, &w[1..]),
                }))
            }
            CELLS => {
                if !w.is_empty() {
                    if !w.len().is_multiple_of(3) {
                        return Err("CELLS takes (state, k0, k1) triples".into());
                    }
                    let prog = self.prog();
                    let mut list = Vec::with_capacity(w.len() / 3);
                    for t in w.chunks(3) {
                        let s = unname(t[0]);
                        let i = prog.state(&s).ok_or_else(|| format!("no state {s}"))?;
                        if prog.states[i].ext {
                            return Err(format!("{s} is extern: ask EXTERNS2"));
                        }
                        list.push((i as u8, t[1], t[2]));
                    }
                    *cells = list;
                }
                let list = cells.clone();
                Ok(Frame::new(OK, self.read(&list)))
            }
            EXTERNS | EXTERNS2 => {
                let ext = self.externs(w)?;
                let prog = self.prog();
                let mut out = Vec::new();
                for (s, k0, k1, v) in ext {
                    let n = name(&prog.states[s as usize].name);
                    if req.tag == EXTERNS {
                        if k1 != TlU256::ZERO {
                            return Err("a two-key extern: ask EXTERNS2".into());
                        }
                        out.extend([n, k0, v]);
                    } else {
                        out.extend([n, k0, k1, v]);
                    }
                }
                Ok(Frame::new(OK, out))
            }
            WITNESS => Ok(Frame::new(OK, self.witness(w)?)),
            ENV if matches!(self, Alt::Pre { .. }) => {
                let Alt::Pre { h, .. } = self else { unreachable!() };
                if w.len() != 4 {
                    return Err("ENV takes kind, a, b, c".into());
                }
                h.env(&unname(w[0]), w[1], w[2], w[3])?;
                Ok(Frame::new(OK, vec![]))
            }
            TIME if matches!(self, Alt::Pre { .. }) => {
                let Alt::Pre { h, .. } = self else { unreachable!() };
                if w.len() != 1 {
                    return Err("TIME takes the block timestamp".into());
                }
                h.set_time(small(w[0])?);
                Ok(Frame::new(OK, vec![]))
            }
            UNIVERSE if matches!(self, Alt::Pre { .. }) => {
                // tip20's six-count layout (docs/ARCHITECTURE.md, Oracle): actors,
                // addresses, bytes32 words (as roles), 0 logo URIs, u64 ids
                // (as policy ids), 0 simple policies; then the keys.
                let Alt::Pre { h, .. } = self else { unreachable!() };
                let u = h.universe();
                let na = u.addrs.iter().filter(|a| a.1.starts_with("actor")).count();
                let mut out: Vec<TlU256> = [na, u.addrs.len(), u.words.len(), 0, u.ids.len(), 0]
                    .iter()
                    .map(|n| TlU256::from_u64(*n as u64))
                    .collect();
                out.extend(u.addrs.iter().map(|a| addr_to_tl(a.0)));
                out.extend(u.words.iter().map(|w| w.0));
                out.extend(u.ids.iter().map(|i| TlU256::from_u64(*i)));
                Ok(Frame::new(OK, out))
            }
            UNIVERSE if matches!(self, Alt::Fees { .. }) => {
                // tip20's six-count layout: actors, addresses (the universe's,
                // then FEE_MANAGER), the pool ids (as roles: x-major over the
                // four tokens), 0 logo URIs, 0 policy ids, 0 simple policies;
                // then the keys.
                let Alt::Fees { u, .. } = self else { unreachable!() };
                let mut out: Vec<TlU256> = [u.n_actors, u.addrs.len() + 1, u.pools.len(), 0, 0, 0]
                    .iter()
                    .map(|n| TlU256::from_u64(*n as u64))
                    .collect();
                out.extend(u.addrs.iter().map(|a| addr_to_tl(*a)));
                out.push(addr_to_tl(TIP_FEE_MANAGER_ADDRESS));
                out.extend(u.pools.iter().map(|p| crate::full::b256_to_tl(p.0)));
                Ok(Frame::new(OK, out))
            }
            ENV => {
                let Alt::Fees { u, rf, .. } = self else {
                    return Err("this program has no ENV kinds".into());
                };
                if w.len() != 4 {
                    return Err("ENV takes kind, a, b, c".into());
                }
                let actors: Vec<Address> = u.addrs[..u.n_actors].to_vec();
                let r = match unname(w[0]).as_str() {
                    "blacklist" => {
                        let a = tl_to_addr(w[1]);
                        let account = if a == TIP_FEE_MANAGER_ADDRESS {
                            None
                        } else {
                            Some(actors.iter().position(|x| *x == a).ok_or("account not an actor")?)
                        };
                        rf.env(fees::FeeEnv::Blacklist { account, set: small(w[2])? == 1 }, &actors)
                    }
                    "pause" => {
                        let t = tl_to_addr(w[1]);
                        let token = rf.tokens.iter().position(|x| *x == t).ok_or("not a token")?;
                        rf.env(fees::FeeEnv::Pause { token, pause: small(w[2])? == 1 }, &actors)
                    }
                    "whale" => {
                        let t = tl_to_addr(w[1]);
                        let token = rf.tokens.iter().position(|x| *x == t).ok_or("not a token")?;
                        let a = tl_to_addr(w[2]);
                        let holder = actors.iter().position(|x| *x == a).ok_or("holder not an actor")?;
                        rf.env(fees::FeeEnv::Whale { token, holder, sweep: small(w[3])? == 1 }, &actors)
                    }
                    "endtx" => {
                        rf.clear_transient();
                        Ok(())
                    }
                    k => return Err(format!("unknown ENV kind {k}")),
                };
                Ok(res(r))
            }
            EDIT => Err("EDIT is drawn by the recorder's generator; a live driver cannot ask it".into()),
            NEW => unreachable!("Server handles NEW"),
            t => Err(format!("request {t} is not served for this program")),
        }
    }
}
