// The toy core: a hand-written wasm module that implements the host ABI
// (TEMPOFLARE.md, "The host ABI") so host/worker.js runs end to end before
// tl0c's wasm backend lands. It is the same toy follower as
// src-tl/cf/toy.tl (the DST's reference core): it fetches numbered blocks
// from an upstream, applies block n only when it is exactly height + 1,
// keeps height, a running FNV-1a hash and the blocks in pages, and writes
// each block to R2 as an immutable read for the edge.
//
//   node tests/cf/toycore.mjs OUT.wasm [PAGES] [import]
//
// PAGES of 64 KiB (default 1024 = 64 MiB), min == max. With 'import' the
// module imports its memory as tf.memory instead of exporting it (the host
// then owns the one memory and reuses it across reboots).
//
// RPC methods (dispatch by substring, it is a toy): tf_count (a counter
// page), tf_status, tf_blob (BLOB_GET), tf_bench (host-cost microbenches),
// tf_noop, and the contract canaries tf_halt, tf_nosync, tf_late, which the
// host must roll back.
import { writeFileSync } from 'node:fs';
import {
  Module, i64, add, sub, mul, divu, remu, and, or, xor, shl, shru, eq, ne, ltu, gtu, leu, geu, lts, eqz,
  load8, load32, load64, store8, store32, store64, memcopy, memsize, drop, ret, trap, if_, while_, brk, orc,
} from './wasm.mjs';

export const IN = 0x10000;
export const CAP = 4194304; // TF_IN_CAP = TF_OUT_CAP
export const OUT = IN + CAP;
const BENCH = OUT + CAP; // 1 MiB of bench values
const BENCH_CAP = 1048576;
const CFG = 0x8000; // 4 KiB of config
const SCR = 0x9000; // 4 KiB of scratch
const DIG = 0xa000; // digits
const META = 1, BLK = 2, BENCHT = 3; // table ids
const FNV_OFF = 0xcbf29ce484222325n, FNV_PRIME = 0x100000001b3n;

export function build(pages = 1024, importMemory = false) {
  const m = new Module();
  m.pages = pages;
  if (importMemory) m.memImport = ['tf', 'memory'];
  if ((BENCH + BENCH_CAP) > pages * 65536) throw new Error('toy needs ' + Math.ceil((BENCH + BENCH_CAP) / 65536) + ' pages');
  m.import('tf', 'log', 2, 0);
  m.import('tf', 'now', 0, 1);
  m.import('tf', 'rand', 2, 0);
  m.import('tf', 'pg_get', 5, 1);
  m.import('tf', 'pg_put', 5, 0);
  m.import('tf', 'pg_del', 3, 0);
  m.import('tf', 'pg_sync', 0, 1);
  m.import('tf', 'halt', 1, 0);
  for (const g of ['op', 'rs', 'elen', 'up_p', 'up_l', 'role']) m.global(g);

  // static strings
  const D = {};
  let dp = 0x100;
  const S = (name, s) => {
    const b = Buffer.from(s);
    D[name] = [dp, b.length];
    m.bytes(dp, b);
    dp += b.length;
  };
  S('h', 'h'); S('x', 'x'); S('t', 't'); S('c', 'c'); S('b', 'b');
  S('up', 'up='); S('replica', 'role=replica'); S('block', '/block/');
  S('rpc_blk', 'rpc/tf_getBlock/['); S('rb', ']'); S('rpc_blk1', 'rpc/tf_getBlock/[1]');
  S('id', '"id":'); S('null', 'null');
  S('rhead', '{"jsonrpc":"2.0","id":'); S('rres', ',"result":');
  S('rerr', ',"error":{"code":-32601,"message":"method not found"}}');
  S('s_h', '{"height":"'); S('s_x', '","hash":"'); S('s_t', '","ticks":"'); S('s_c', '","count":"'); S('s_b', '","blob":"'); S('s_end', '"}');
  for (const k of ['tf_count', 'tf_status', 'tf_blob', 'tf_bench', 'tf_halt', 'tf_nosync', 'tf_late', 'tf_noop']) S(k, k);
  S('a_op', '"op":'); S('a_n', '"n":'); S('a_v', '"v":');
  if (dp > CFG) throw new Error('strings overflow');
  const ad = (k) => i64(D[k][0]);
  const ln = (k) => i64(D[k][1]);

  const ws = (L, k) => L.call('wmem', ad(k), ln(k));
  const q = (c) => i64(c.charCodeAt(0));

  // ---- output records ----
  m.func('w8', ['b'], [], 0, (L) => [
    if_(geu(L.gget('op'), i64(CAP)), trap()),
    store8(add(i64(OUT), L.gget('op')), L.get('b')),
    L.gset('op', add(L.gget('op'), i64(1))),
  ]);
  m.func('w64', ['v'], [], 0, (L) => [
    if_(gtu(add(L.gget('op'), i64(8)), i64(CAP)), trap()),
    store64(add(i64(OUT), L.gget('op')), L.get('v')),
    L.gset('op', add(L.gget('op'), i64(8))),
  ]);
  m.func('wmem', ['p', 'n'], [], 0, (L) => [
    if_(gtu(L.get('n'), i64(CAP)), trap()),
    if_(gtu(add(L.gget('op'), L.get('n')), i64(CAP)), trap()),
    memcopy(add(i64(OUT), L.gget('op')), L.get('p'), L.get('n')),
    L.gset('op', add(L.gget('op'), L.get('n'))),
  ]);
  m.func('rec', ['k'], [], 0, (L) => [
    if_(gtu(add(L.gget('op'), i64(8)), i64(CAP)), trap()),
    L.gset('rs', L.gget('op')),
    store32(add(i64(OUT), L.gget('op')), L.get('k')),
    store32(add(i64(OUT + 4), L.gget('op')), i64(0)),
    L.gset('op', add(L.gget('op'), i64(8))),
  ]);
  m.func('recend', [], [], 0, (L) => [
    store32(add(i64(OUT + 4), L.gget('rs')), sub(sub(L.gget('op'), L.gget('rs')), i64(8))),
  ]);
  m.func('wdec', ['v'], ['i'], 0, (L) => [
    if_(eqz(L.get('v')), [L.call('w8', q('0')), ret()]),
    L.set('i', i64(20)),
    while_(ne(L.get('v'), i64(0)), [
      L.set('i', sub(L.get('i'), i64(1))),
      store8(add(i64(DIG), L.get('i')), add(remu(L.get('v'), i64(10)), i64(48))),
      L.set('v', divu(L.get('v'), i64(10))),
    ]),
    L.call('wmem', add(i64(DIG), L.get('i')), sub(i64(20), L.get('i'))),
  ]);
  m.func('whex', ['v'], ['i', 'd'], 0, (L) => [
    L.call('w8', q('0')), L.call('w8', q('x')),
    if_(eqz(L.get('v')), [L.call('w8', q('0')), ret()]),
    L.set('i', i64(16)),
    while_(ne(L.get('v'), i64(0)), [
      L.set('i', sub(L.get('i'), i64(1))),
      L.set('d', and(L.get('v'), i64(15))),
      if_(ltu(L.get('d'), i64(10)),
        store8(add(i64(DIG), L.get('i')), add(L.get('d'), i64(48))),
        store8(add(i64(DIG), L.get('i')), add(L.get('d'), i64(87)))),
      L.set('v', shru(L.get('v'), i64(4))),
    ]),
    L.call('wmem', add(i64(DIG), L.get('i')), sub(i64(16), L.get('i'))),
  ]);

  // ---- pages ----
  m.func('getu', ['t', 'kp', 'kl'], [], 1, (L) => [
    if_(eq(L.call('pg_get', L.get('t'), L.get('kp'), L.get('kl'), i64(SCR), i64(8)), i64(8)), ret(load64(i64(SCR)))),
    i64(0),
  ]);
  m.func('putu', ['t', 'kp', 'kl', 'v'], [], 0, (L) => [
    store64(i64(SCR), L.get('v')),
    L.call('pg_put', L.get('t'), L.get('kp'), L.get('kl'), i64(SCR), i64(8)),
  ]);
  const getm = (L, k) => L.call('getu', i64(META), ad(k), ln(k));
  const putm = (L, k, v) => L.call('putu', i64(META), ad(k), ln(k), v);

  // ---- bytes ----
  m.func('fnv', ['h', 'p', 'n'], ['i'], 1, (L) => [
    while_(ltu(L.get('i'), L.get('n')), [
      L.set('h', mul(xor(L.get('h'), load8(add(L.get('p'), L.get('i')))), i64(FNV_PRIME))),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    L.get('h'),
  ]);
  m.func('memeq', ['a', 'b', 'n'], ['i'], 1, (L) => [
    while_(ltu(L.get('i'), L.get('n')), [
      if_(ne(load8(add(L.get('a'), L.get('i'))), load8(add(L.get('b'), L.get('i')))), ret(i64(0))),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    i64(1),
  ]);
  // the first index of q[0..m) in p[0..n), or -1
  m.func('find', ['p', 'n', 'q', 'm'], ['i'], 1, (L) => [
    if_(gtu(L.get('m'), L.get('n')), ret(i64(-1))),
    while_(leu(L.get('i'), sub(L.get('n'), L.get('m'))), [
      if_(eq(L.call('memeq', add(L.get('p'), L.get('i')), L.get('q'), L.get('m')), i64(1)), ret(L.get('i'))),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    i64(-1),
  ]);
  const has = (L, k) => ne(L.call('find', i64(IN), L.gget('elen'), ad(k), ln(k)), i64(-1));
  // the decimal number after pattern k in the event, or 0
  m.func('num_after', ['qp', 'ql'], ['i', 'v', 'c'], 1, (L) => [
    L.set('i', L.call('find', i64(IN), L.gget('elen'), L.get('qp'), L.get('ql'))),
    if_(eq(L.get('i'), i64(-1)), ret(i64(0))),
    L.set('i', add(L.get('i'), L.get('ql'))),
    while_(andc32(ltu(L.get('i'), L.gget('elen')), eq(load8(add(i64(IN), L.get('i'))), q(' '))), [
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    while_(ltu(L.get('i'), L.gget('elen')), [
      L.set('c', load8(add(i64(IN), L.get('i')))),
      if_(orc(ltu(L.get('c'), i64(48)), gtu(L.get('c'), i64(57))), brk(2)),
      L.set('v', add(mul(L.get('v'), i64(10)), sub(L.get('c'), i64(48)))),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    L.get('v'),
  ]);
  // the request's id, verbatim (up to 64 bytes), or null
  m.func('wid', [], ['i', 's', 'c'], 0, (L) => [
    L.set('i', L.call('find', i64(IN), L.gget('elen'), ad('id'), ln('id'))),
    if_(eq(L.get('i'), i64(-1)), [ws(L, 'null'), ret()]),
    L.set('i', add(L.get('i'), ln('id'))),
    L.set('s', L.get('i')),
    while_(ltu(L.get('i'), L.gget('elen')), [
      L.set('c', load8(add(i64(IN), L.get('i')))),
      if_(orc(eq(L.get('c'), q(',')), eq(L.get('c'), q('}'))), brk(2)),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    if_(orc(eq(L.get('i'), L.get('s')), gtu(sub(L.get('i'), L.get('s')), i64(64))), [ws(L, 'null'), ret()]),
    L.call('wmem', add(i64(IN), L.get('s')), sub(L.get('i'), L.get('s'))),
  ]);
  m.func('reply_begin', [], [], 0, (L) => [L.call('rec', i64(4)), ws(L, 'rhead'), L.call('wid'), ws(L, 'rres')]);
  m.func('reply_end', [], [], 0, (L) => [L.call('w8', q('}')), L.call('recend')]);
  m.func('reply_hex', ['v'], [], 0, (L) => [
    L.call('reply_begin'), L.call('w8', q('"')), L.call('whex', L.get('v')), L.call('w8', q('"')), L.call('reply_end'),
  ]);

  // ---- exports ----
  m.func('tf_in', [], [], 1, () => [i64(IN)], true);
  m.func('tf_out', [], [], 1, () => [i64(OUT)], true);
  m.func('tf_init', ['p', 'n'], ['i'], 1, (L) => [
    if_(gtu(L.get('n'), i64(4096)), ret(i64(1))),
    memcopy(i64(CFG), L.get('p'), L.get('n')),
    L.set('i', L.call('find', i64(CFG), L.get('n'), ad('up'), ln('up'))),
    if_(ne(L.get('i'), i64(-1)), [
      L.set('i', add(L.get('i'), ln('up'))),
      L.gset('up_p', add(i64(CFG), L.get('i'))),
      while_(andc32(ltu(L.get('i'), L.get('n')), ne(load8(add(i64(CFG), L.get('i'))), i64(10))), [
        L.set('i', add(L.get('i'), i64(1))),
      ]),
      L.gset('up_l', sub(add(i64(CFG), L.get('i')), L.gget('up_p'))),
    ]),
    if_(ne(L.call('find', i64(CFG), L.get('n'), ad('replica'), ln('replica')), i64(-1)), L.gset('role', i64(1))),
    i64(0),
  ], true);
  m.func('fetch_block', ['n'], [], 0, (L) => [
    L.call('rec', i64(1)), L.call('wmem', L.gget('up_p'), L.gget('up_l')), ws(L, 'block'),
    L.call('wdec', L.get('n')), L.call('w8', i64(0)), L.call('recend'),
  ]);
  m.func('on_tick', [], ['t', 'h'], 0, (L) => [
    L.set('t', add(getm(L, 't'), i64(1))),
    putm(L, 't', L.get('t')),
    drop(L.call('pg_sync')),
    L.set('h', getm(L, 'h')),
    if_(ne(L.gget('up_l'), i64(0)), L.call('fetch_block', add(L.get('h'), i64(1)))),
    L.call('rec', i64(5)), L.call('w64', add(L.call('now'), i64(250000000))), L.call('recend'),
  ]);
  m.func('on_fetched', [], ['st', 'ul', 'u', 'i', 'n', 'c', 'h', 'x', 'b', 'bl'], 0, (L) => [
    if_(ltu(L.gget('elen'), i64(8)), L.call('halt', i64(3))),
    L.set('st', load32(i64(IN))),
    L.set('ul', load32(i64(IN + 4))),
    if_(gtu(add(L.get('ul'), i64(8)), L.gget('elen')), L.call('halt', i64(3))),
    if_(ne(L.get('st'), i64(200)), ret()),
    L.set('u', i64(IN + 8)),
    // the block number: the digits after the url's last '/'
    L.set('i', L.get('ul')),
    while_(gtu(L.get('i'), i64(0)), [
      if_(eq(load8(add(L.get('u'), sub(L.get('i'), i64(1)))), q('/')), brk(2)),
      L.set('i', sub(L.get('i'), i64(1))),
    ]),
    while_(ltu(L.get('i'), L.get('ul')), [
      L.set('c', load8(add(L.get('u'), L.get('i')))),
      if_(orc(ltu(L.get('c'), i64(48)), gtu(L.get('c'), i64(57))), ret()),
      L.set('n', add(mul(L.get('n'), i64(10)), sub(L.get('c'), i64(48)))),
      L.set('i', add(L.get('i'), i64(1))),
    ]),
    L.set('h', getm(L, 'h')),
    // idempotent: a duplicate, stale or early block changes nothing
    if_(ne(L.get('n'), add(L.get('h'), i64(1))), ret()),
    L.set('b', add(L.get('u'), L.get('ul'))),
    L.set('bl', sub(sub(L.gget('elen'), i64(8)), L.get('ul'))),
    if_(gtu(L.get('bl'), i64(1048576)), L.call('halt', i64(4))),
    if_(eqz(L.get('h')), L.set('x', i64(FNV_OFF)), L.set('x', getm(L, 'x'))),
    L.set('x', L.call('fnv', L.get('x'), L.get('b'), L.get('bl'))),
    putm(L, 'h', L.get('n')),
    putm(L, 'x', L.get('x')),
    store64(i64(SCR + 64), L.get('n')),
    L.call('pg_put', i64(BLK), i64(SCR + 64), i64(8), L.get('b'), L.get('bl')),
    drop(L.call('pg_sync')),
    L.call('rec', i64(2)), ws(L, 'rpc_blk'), L.call('wdec', L.get('n')), ws(L, 'rb'), L.call('w8', i64(0)),
    L.call('wmem', L.get('b'), L.get('bl')), L.call('recend'),
    if_(ne(L.gget('up_l'), i64(0)), L.call('fetch_block', add(L.get('n'), i64(1)))),
  ]);
  m.func('on_blob', [], ['f', 'kl'], 0, (L) => [
    if_(ltu(L.gget('elen'), i64(8)), L.call('halt', i64(3))),
    L.set('f', load32(i64(IN))),
    L.set('kl', load32(i64(IN + 4))),
    if_(gtu(add(L.get('kl'), i64(8)), L.gget('elen')), L.call('halt', i64(3))),
    putm(L, 'b', or(shl(L.get('f'), i64(32)), sub(sub(L.gget('elen'), i64(8)), L.get('kl')))),
    drop(L.call('pg_sync')),
  ]);
  m.func('bench', ['o', 'n', 'v'], ['i', 's'], 1, (L) => [
    if_(gtu(L.get('v'), i64(BENCH_CAP)), L.call('halt', i64(5))),
    if_(eq(L.get('o'), i64(1)), [ // n puts of v bytes
      while_(ltu(L.get('i'), L.get('n')), [
        store64(i64(SCR + 64), L.get('i')),
        if_(geu(L.get('v'), i64(8)), store64(i64(BENCH), L.get('i'))),
        L.call('pg_put', i64(BENCHT), i64(SCR + 64), i64(8), i64(BENCH), L.get('v')),
        L.set('i', add(L.get('i'), i64(1))),
      ]),
      drop(L.call('pg_sync')),
      ret(L.get('n')),
    ]),
    if_(eq(L.get('o'), i64(2)), [ // n gets over the first v keys
      if_(eqz(L.get('v')), L.set('v', i64(1))),
      while_(ltu(L.get('i'), L.get('n')), [
        store64(i64(SCR + 64), remu(L.get('i'), L.get('v'))),
        L.set('s', add(L.get('s'), L.call('pg_get', i64(BENCHT), i64(SCR + 64), i64(8), i64(BENCH), i64(BENCH_CAP)))),
        L.set('i', add(L.get('i'), i64(1))),
      ]),
      ret(L.get('s')),
    ]),
    if_(eq(L.get('o'), i64(3)), [ // n calls of now()
      while_(ltu(L.get('i'), L.get('n')), [
        L.set('s', xor(L.get('s'), L.call('now'))),
        L.set('i', add(L.get('i'), i64(1))),
      ]),
      ret(L.get('n')),
    ]),
    if_(eq(L.get('o'), i64(4)), [ // write every 4 KiB of the memory, so all of it is resident
      L.set('s', mul(memsize(), i64(65536))),
      while_(ltu(L.get('i'), L.get('s')), [
        store8(L.get('i'), load8(L.get('i'))),
        L.set('i', add(L.get('i'), i64(4096))),
      ]),
      ret(memsize()),
    ]),
    if_(eq(L.get('o'), i64(5)), [ // n deletes
      while_(ltu(L.get('i'), L.get('n')), [
        store64(i64(SCR + 64), L.get('i')),
        L.call('pg_del', i64(BENCHT), i64(SCR + 64), i64(8)),
        L.set('i', add(L.get('i'), i64(1))),
      ]),
      drop(L.call('pg_sync')),
      ret(L.get('n')),
    ]),
    i64(0),
  ]);
  m.func('on_rpc', [], ['v'], 0, (L) => [
    if_(has(L, 'tf_count'), [
      L.set('v', add(getm(L, 'c'), i64(1))),
      putm(L, 'c', L.get('v')),
      drop(L.call('pg_sync')),
      L.call('reply_hex', L.get('v')),
      ret(),
    ]),
    if_(has(L, 'tf_status'), [
      L.call('reply_begin'),
      ws(L, 's_h'), L.call('whex', getm(L, 'h')),
      ws(L, 's_x'), L.call('whex', getm(L, 'x')),
      ws(L, 's_t'), L.call('whex', getm(L, 't')),
      ws(L, 's_c'), L.call('whex', getm(L, 'c')),
      ws(L, 's_b'), L.call('whex', getm(L, 'b')),
      ws(L, 's_end'),
      L.call('reply_end'),
      ret(),
    ]),
    if_(has(L, 'tf_blob'), [
      L.call('rec', i64(3)), ws(L, 'rpc_blk1'), L.call('recend'),
      L.call('reply_hex', i64(1)),
      ret(),
    ]),
    if_(has(L, 'tf_bench'), [
      L.call('reply_hex', L.call('bench', L.call('num_after', ad('a_op'), ln('a_op')),
        L.call('num_after', ad('a_n'), ln('a_n')), L.call('num_after', ad('a_v'), ln('a_v')))),
      ret(),
    ]),
    if_(has(L, 'tf_halt'), [putm(L, 'c', i64(999)), L.call('halt', i64(7)), ret()]),
    if_(has(L, 'tf_nosync'), [putm(L, 'c', i64(999)), L.call('reply_hex', i64(0)), ret()]),
    if_(has(L, 'tf_late'), [drop(L.call('pg_sync')), putm(L, 'c', i64(999)), L.call('reply_hex', i64(0)), ret()]),
    if_(has(L, 'tf_noop'), [L.call('reply_hex', i64(0)), ret()]),
    L.call('rec', i64(4)), ws(L, 'rhead'), L.call('wid'), ws(L, 'rerr'), L.call('recend'),
  ]);
  m.func('tf_step', ['k', 'n'], [], 1, (L) => [
    if_(gtu(L.get('n'), i64(CAP)), L.call('halt', i64(1))),
    L.gset('op', i64(0)),
    L.gset('elen', L.get('n')),
    if_(eq(L.get('k'), i64(1)), [L.call('on_tick'), ret(L.gget('op'))]),
    if_(eq(L.get('k'), i64(2)), [L.call('on_fetched'), ret(L.gget('op'))]),
    if_(eq(L.get('k'), i64(3)), [L.call('on_blob'), ret(L.gget('op'))]),
    if_(eq(L.get('k'), i64(4)), [L.call('on_rpc'), ret(L.gget('op'))]),
    L.call('halt', i64(2)),
    i64(0),
  ], true);
  return m.emit();
}

function andc32(a, b) {
  return [a, b, 0x71];
}

// The toy's running hash over blocks 1..n, for tests to compare.
export function fnvChain(blocks) {
  let h = FNV_OFF;
  for (const b of blocks) for (const c of b) h = BigInt.asUintN(64, (h ^ BigInt(c)) * FNV_PRIME);
  return h;
}

if (import.meta.url === 'file://' + process.argv[1]) {
  const out = process.argv[2];
  const pages = Number(process.argv[3] || 1024);
  const imp = process.argv[4] === 'import';
  const bytes = build(pages, imp);
  writeFileSync(out, bytes);
  console.log('toycore: ' + out + ' ' + bytes.length + ' bytes, memory ' + pages + ' pages (' + (pages * 65536 / 1048576) + ' MiB) min == max, ' + (imp ? 'imported' : 'exported'));
}
