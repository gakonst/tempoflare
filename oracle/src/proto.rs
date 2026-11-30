//! The wire protocol of docs/ARCHITECTURE.md, Oracle (v2): binary frames between a
//! driver written in tempolang (src-tl/oracle/live.tl, replay.tl) and the
//! reference. Server answers request frames from Tempo's precompile
//! (full::Reference); src/bin/tl-ref.rs serves it on stdin/stdout. The
//! drivers, the generator and the comparison live in tempolang.

use std::io::{self, Read, Write};

use tempo_chainspec::hardfork::TempoHardfork;
use crate::meta::Program;
use crate::word::U256 as TlU256;

use crate::full::{self, Env, PermitSig, Reference, Universe};

/// A v1 trace; v2 traces (TIME, PERMIT, UNIVERSE frames) start with MAGIC2.
pub const MAGIC: &[u8; 8] = b"TLORTRC1";
pub const MAGIC2: &[u8; 8] = b"TLORTRC2";

pub const NEW: u32 = 1;
pub const OP: u32 = 2;
pub const CELLS: u32 = 3;
pub const EXTERNS: u32 = 4;
pub const ENV: u32 = 5;
pub const REGRANT: u32 = 6;
pub const COUNTER: u32 = 7;
// v2
pub const TIME: u32 = 8;
pub const PERMIT: u32 = 9;
pub const UNIVERSE: u32 = 10;
// cover (v2, programs beyond tip20)
/// Like EXTERNS, with (state, k0, k1, value) quadruples, for two-key externs;
/// its words may be the coming OP's (externs priced on its arguments).
pub const EXTERNS2: u32 = 16;
/// A raw-storage edit or fresh genesis the shim's generator made (trace only).
pub const EDIT: u32 = 17;
/// An OP's words; the reply fills its WITNESS arguments with the reference's values.
pub const WITNESS: u32 = 18;

pub const OK: u32 = 0;
pub const REVERT: u32 = 1;
pub const ERROR: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub tag: u32,
    pub words: Vec<TlU256>,
}

impl Frame {
    pub fn new(tag: u32, words: Vec<TlU256>) -> Self {
        Frame { tag, words }
    }
}

/// A name packed into a word: byte i of the name is byte i of the word; a
/// name longer than 32 bytes (such as the revert reason
/// KeyAuthorizationWitnessAlreadyBurned) is its first 32 bytes.
pub fn name(s: &str) -> TlU256 {
    let b = &s.as_bytes()[..s.len().min(32)];
    let mut bytes = [0u8; 32];
    bytes[..b.len()].copy_from_slice(b);
    word_from_bytes(&bytes)
}

pub fn unname(w: TlU256) -> String {
    let bytes = word_bytes(w);
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(32);
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Several words of text (an ERROR message).
pub fn text_words(s: &str) -> Vec<TlU256> {
    s.as_bytes()
        .chunks(32)
        .map(|c| {
            let mut bytes = [0u8; 32];
            bytes[..c.len()].copy_from_slice(c);
            word_from_bytes(&bytes)
        })
        .collect()
}

pub fn word_bytes(w: TlU256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in w.0.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

pub fn word_from_bytes(b: &[u8; 32]) -> TlU256 {
    let mut limbs = [0u64; 4];
    for (i, l) in limbs.iter_mut().enumerate() {
        *l = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
    }
    TlU256(limbs)
}

pub fn write_frame(w: &mut impl Write, f: &Frame) -> io::Result<()> {
    let mut buf = Vec::with_capacity(8 + 32 * f.words.len());
    buf.extend_from_slice(&f.tag.to_le_bytes());
    buf.extend_from_slice(&(f.words.len() as u32).to_le_bytes());
    for x in &f.words {
        buf.extend_from_slice(&word_bytes(*x));
    }
    w.write_all(&buf)
}

/// The next frame, or None at a clean end of input.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Frame>> {
    let mut head = [0u8; 8];
    match r.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let tag = u32::from_le_bytes(head[..4].try_into().expect("4 bytes"));
    let n = u32::from_le_bytes(head[4..].try_into().expect("4 bytes")) as usize;
    let mut words = Vec::with_capacity(n);
    let mut b = [0u8; 32];
    for _ in 0..n {
        r.read_exact(&mut b)?;
        words.push(word_from_bytes(&b));
    }
    Ok(Some(Frame { tag, words }))
}

fn fork_of(n: u64) -> Option<TempoHardfork> {
    match n {
        7 => Some(TempoHardfork::T7),
        12 => Some(TempoHardfork::T12),
        15 => Some(TempoHardfork::T15),
        _ => None,
    }
}

fn small(w: TlU256) -> Result<u64, String> {
    if w.0[1] | w.0[2] | w.0[3] != 0 { Err("number above 2^64".into()) } else { Ok(w.0[0]) }
}

/// The reference behind the protocol.
pub struct Server {
    pub prog: Program,
    pub state: Option<(Universe, Reference)>,
    cells: Vec<(u8, TlU256, TlU256)>,
    /// The program NEW selected when it is not tip20 (proto_programs.rs).
    pub alt: Option<Box<crate::proto_programs::Alt>>,
}

impl Server {
    pub fn new(prog: Program) -> Self {
        Server { prog, state: None, cells: Vec::new(), alt: None }
    }

    pub fn handle(&mut self, req: &Frame) -> Frame {
        match self.serve(req) {
            Ok(f) => f,
            Err(e) => Frame::new(ERROR, text_words(&e)),
        }
    }

    fn res(r: full::Res) -> Frame {
        match r {
            Ok(()) => Frame::new(OK, vec![]),
            Err(e) => Frame::new(REVERT, vec![name(&e)]),
        }
    }

    fn serve(&mut self, req: &Frame) -> Result<Frame, String> {
        let w = &req.words;
        if req.tag == NEW {
            if w.len() < 2 || w.len() > 4 {
                return Err("NEW takes fork, actors[, program[, seed]]".into());
            }
            let fork = fork_of(small(w[0])?).ok_or("fork must be 7, 12 or 15")?;
            let program = w.get(2).map(|p| unname(*p)).unwrap_or_else(|| "tip20".into());
            self.alt = None;
            self.cells.clear();
            if program != "tip20" {
                let seed = w.get(3).map(|s| small(*s)).transpose()?.unwrap_or(0);
                let (alt, out) = crate::proto_programs::Alt::new(&program, fork, small(w[1])? as usize, seed)?;
                self.state = None;
                self.alt = Some(Box::new(alt));
                return Ok(Frame::new(OK, out));
            }
            let (u, rf) = full::universe(fork, small(w[1])? as usize);
            let mut out = vec![crate::addr_to_tl(u.token)];
            out.extend(u.addrs.iter().map(|a| crate::addr_to_tl(*a)));
            self.state = Some((u, rf));
            self.cells.clear();
            return Ok(Frame::new(OK, out));
        }
        if let Some(alt) = self.alt.as_mut() {
            return alt.serve(req, &mut self.cells);
        }
        let prog = &self.prog;
        let (u, rf) = self.state.as_mut().ok_or("no token: send NEW first")?;
        match req.tag {
            OP => {
                let op_name = unname(*w.first().ok_or("OP takes a name")?);
                let op = prog.op(&op_name).ok_or_else(|| format!("no op {op_name}"))?;
                if w.len() - 1 != prog.ops[op].params.len() {
                    return Err(format!("{op_name} takes {} args", prog.ops[op].params.len()));
                }
                Ok(Self::res(rf.op(&op_name, &w[1..])))
            }
            CELLS => {
                if !w.is_empty() {
                    if !w.len().is_multiple_of(3) {
                        return Err("CELLS takes (state, k0, k1) triples".into());
                    }
                    let mut cells = Vec::with_capacity(w.len() / 3);
                    for t in w.chunks(3) {
                        let s = unname(t[0]);
                        let i = prog.state(&s).ok_or_else(|| format!("no state {s}"))?;
                        if prog.states[i].ext {
                            return Err(format!("{s} is extern: ask EXTERNS"));
                        }
                        cells.push((i as u8, t[1], t[2]));
                    }
                    self.cells = cells;
                }
                Ok(Frame::new(OK, rf.snapshot(prog, &self.cells)))
            }
            EXTERNS => {
                let mut out = Vec::new();
                for (s, k, v) in rf.externs(prog, u) {
                    out.extend([name(&prog.states[s as usize].name), k, v]);
                }
                Ok(Frame::new(OK, out))
            }
            ENV => {
                if w.len() != 4 {
                    return Err("ENV takes kind, a, b, c".into());
                }
                let e = match unname(w[0]).as_str() {
                    "create" => Env::CreatePolicy { whitelist: small(w[1])? == 1 },
                    "compound" => {
                        Env::CreateCompound { sender: small(w[1])?, recipient: small(w[2])?, mint: small(w[3])? }
                    }
                    "modify" => {
                        let a = full::tl_to_addr(w[2]);
                        let account = u.addrs.iter().position(|x| *x == a).ok_or("account outside the universe")?;
                        Env::Modify { policy: small(w[1])?, account, set: small(w[3])? == 1 }
                    }
                    k => return Err(format!("unknown ENV kind {k}")),
                };
                Ok(Self::res(rf.env(e, &u.addrs, u.policy_admin)))
            }
            REGRANT => {
                rf.regrant_admin(u.addrs[0]);
                Ok(Frame::new(OK, vec![]))
            }
            COUNTER => Ok(Frame::new(OK, vec![TlU256::from_u64(rf.policy_counter())])),
            TIME => {
                if w.len() != 1 {
                    return Err("TIME takes the block timestamp".into());
                }
                rf.set_timestamp(crate::from_tl(w[0]));
                Ok(Frame::new(OK, vec![]))
            }
            PERMIT => {
                if w.len() != 6 {
                    return Err("PERMIT takes owner, spender, value, deadline, mode, v".into());
                }
                let sig = match unname(w[4]).as_str() {
                    "valid" => PermitSig::Valid,
                    "wrong_key" => PermitSig::WrongKey,
                    "wrong_nonce" => PermitSig::WrongNonce,
                    "wrong_deadline" => PermitSig::WrongDeadline,
                    "bad_v" => PermitSig::BadV(u8::try_from(small(w[5])?).map_err(|_| "v above 255")?),
                    "flip_v" => PermitSig::FlipV,
                    m => return Err(format!("unknown PERMIT mode {m}")),
                };
                rf.prepare_permit(&w[..4], sig);
                Ok(Frame::new(OK, vec![]))
            }
            UNIVERSE => {
                let uris = full::logo_uris();
                let mut out = vec![
                    TlU256::from_u64(u.n_actors as u64),
                    TlU256::from_u64(u.addrs.len() as u64),
                    TlU256::from_u64(u.roles.len() as u64),
                    TlU256::from_u64(uris.len() as u64),
                    TlU256::from_u64(u.policies.len() as u64),
                    TlU256::from_u64(rf.simple.len() as u64),
                ];
                out.extend(u.addrs.iter().map(|a| crate::addr_to_tl(*a)));
                out.extend(u.roles.iter().map(|r| full::b256_to_tl(*r)));
                out.extend(uris.iter().map(|(id, _)| *id));
                out.extend(u.policies.iter().map(|p| TlU256::from_u64(*p)));
                out.extend(rf.simple.iter().map(|(id, _)| TlU256::from_u64(*id)));
                Ok(Frame::new(OK, out))
            }
            t => Err(format!("unknown request tag {t}")),
        }
    }
}
