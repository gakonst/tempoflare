#!/bin/sh
# Random transaction streams for the differential fuzz (tests/node/difffuzz/run.sh).
# usage: tests/node/difffuzz/gen.sh <sign> <seed> <blocks> <txs per block>
#   sign: drivers/tx_sign.tl built (run.sh builds it)
# Prints the lines drivers/node_valrpc.tl reads after the genesis input of
# tests/node/rpc_pool/idle: per block <txs> "J eth_sendRawTransaction" lines
# then "P <ms>" (the tl builder proposes on the tip from its pool). The
# transactions come from dev keys 4..9 and are drawn with a Park-Miller
# generator (exact in any awk) from the seed:
#   0x76 calls on a fresh 2D nonce key (nonce 0) or the expiring nonce key,
#     a fee token drawn from the four dev TIP-20s or none, to: a TIP-20
#     (transfer, approve, transferFrom, transferWithMemo, permit with a
#     junk signature, mint, burn), the stablecoin DEX (place, placeFlip,
#     cancel, cancelStaleOrder, swapExactAmountIn/Out, withdraw,
#     createPair), the AccountKeychain (authorizeKey, revokeKey,
#     updateSpendingLimit), the FeeManager (setUserToken,
#     setValidatorToken), genesis contracts, or an empty account; argument
#     words from the dev addresses, tokens, small amounts and ticks, or junk;
#   EIP-1559 / legacy contract creations from key 9 on its protocol nonce
#     (counted up per transaction) with random init code built from
#     SSTORE/SLOAD/LOG/CALL/CREATE/JUMP fragments and raw bytes, ending in
#     STOP, RETURN, REVERT or INVALID;
#   block 1 first deploys three storage contracts (key 9, nonces 0..2:
#     each adds calldata word 1 to its slot word 0 & 7, logs, then calls
#     the address in word 2 with the rest of the calldata, stores the call's
#     success in slot 8, and reverts when word 0 has bit 7 set), creates the
#     DEX pairs of three dev tokens and has keys 4..6 authorize access keys
#     1..3 with spending limits (key authorizations, "Z");
#   0x76 calls into the storage contracts, nesting a call to another one,
#     a TIP-20 or the DEX;
#   0x76 transactions signed by an access key for a root (keychain V2
#     mostly, V1 sometimes; "K"), matched or not, with transfers that may
#     pass the spending limit; key authorizations carried by a root's
#     transaction (limit or none, expired or not); AccountKeychain calls
#     on the access keys (authorizeKey with a limit, revokeKey,
#     updateSpendingLimit);
#   DEX orders around tick 0 so swaps cross resting orders, and cancels of
#     recently placed order ids;
#   valid EIP-2612 permits ("Q": the owner signs over the token's domain and
#     its next permit nonce; some signed by another key, expired or on a
#     stale nonce), often followed by the spender's transferFrom;
#   fee-token switches mid-block: setUserToken, then the same key's
#     transactions with no fee token in the same block;
#   gas limits mostly 1.2M over the intrinsic cost, some only a little over (out of gas
#     midway) and some 2-6M;
#   system-shaped transactions (legacy, to 0x0, r = s = 0) sent to the pool,
#     which must refuse them.
# With <forks> 1 the stream first reschedules the chain spec ("V" lines) so
# the run crosses T8, T11 and T14 at random blocks (T9-T10 with T8, T12-T13
# with T11), and either gives an epoch length ("E") with a DKG outcome as
# the extra data ("X") of each epoch's last block, so the CurrentCommittee
# block-end call writes from T8 on (T15 then unscheduled: its boundary check
# needs the validator config's players), or keeps no epochs and schedules
# T15 near T14; other blocks get random extra data at times, and an epoch's
# outcome is sometimes cut short, so the builder must refuse that proposal
# (the next one carries the whole outcome).
# These draws use a second generator, so the transactions stay those of
# <forks> 0 for the same seed.
# With CREATES=<p> (env, a percentage) block 1 also deploys a CREATE2
# factory (key 9, nonce 3: calldata word 0 a salt, the rest init code; it
# runs CREATE2(salt) and CREATE2(salt + 1) and then reverts when salt bit 8
# is set) and each transaction is, with probability p, a call into it with
# a salt from 0..3 and init code that stores and stops, stores and
# self-destructs (so a later CREATE2 with that salt re-creates the address
# over its cached storage: exec/state.tl's mask), stores and reverts, reads
# the new account's storage, or stores a random slot and self-destructs:
# many creates per block over the same few addresses, with reverts at
# every depth (state.tl's per-account storage index, sx_mask_created,
# sx_unmask, sx_delete).
set -eu
SIGN=$1; SEED=$2; NB=$3; NT=$4; FORKS=${5:-0}
awk -v seed="$SEED" -v nb="$NB" -v nt="$NT" -v fk="$FORKS" -v cr="${CREATES:-0}" '
function rnd(n) { st = (st * 16807) % 2147483647; return st % n }
function rnd2(n) { st2 = (st2 * 48271) % 2147483647; return st2 % n }
function rb2(n,   s) { s = ""; while (n-- > 0) s = s hx(rnd2(256), 2); return s }
function outcome(e,   c, d, p) {
  c = 1 + rnd2(2); d = 1 + rnd2(3); p = 1 + rnd2(5)
  return hx(e % 128, 2) rb2(32) "0000000004" hx(c, 2) rb2(96 * c) hx(d, 2) rb2(32 * d) hx(p, 2) rb2(32 * p) "0000"
}
function systx(   d) {
  d = rnd2(2) ? "80" : "a4" rb2(4) w(hx(b, 4))
  d = "808080940000000000000000000000000000000000000000" "80" d "820a958080"
  return (length(d) / 2 < 56 ? hx(192 + length(d) / 2, 2) : "f8" hx(length(d) / 2, 2)) d
}
function hx(v, w,   s) { s = ""; while (w-- > 0) { s = substr(H, v % 16 + 1, 1) s; v = int(v / 16) } return s }
function rb(n,   s) { s = ""; while (n-- > 0) s = s hx(rnd(256), 2); return s }
function w(v) { return hx(0, 64 - length(v)) v }
function addr() { return substr(ADDR[rnd(NA) + 1], 3) }
function tok() { return substr(TOK[rnd(4) + 1], 3) }
function word(   r) {
  r = rnd(10)
  if (r < 3) return w(addr())
  if (r < 5) return w(tok())
  if (r < 7) return w(hx(rnd(1000000), 8))
  if (r == 7) return w(hx(rnd(2), 1))
  if (r == 8) return (rnd(2) ? w(hx(rnd(200) * 10, 4)) : "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" hx(65536 - rnd(200) * 10, 4))
  return rb(32)
}
function amt() { return w(hx(100000000 + rnd(900000000), 8)) }
function tick(   t) { t = rnd(41) * 100 - 2000; if (rnd(4) == 0) t = rnd(401) * 10 - 2000; if (rnd(20) == 0) t = t + 5; return t < 0 ? "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" hx(65536 + t, 4) : w(hx(t, 4)) }
function tick0(   t) { t = (rnd(7) - 3) * 10; return t < 0 ? "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" hx(65536 + t, 4) : w(hx(t, 4)) }
function args(n,   s) { s = ""; while (n-- > 0) s = s word(); return s }
function tipcall(   r) {
  r = rnd(8)
  if (r == 0) return "a9059cbb" w(addr()) w(hx(rnd(5000), 4))
  if (r == 1) return "095ea7b3" w(addr()) word()
  if (r == 2) return "23b872dd" w(addr()) w(addr()) w(hx(rnd(5000), 4))
  if (r == 3) return "95777d59" w(addr()) w(hx(rnd(5000), 4)) rb(32)
  if (r == 4) return "d505accf" w(addr()) w(addr()) word() word() w("1b") rb(32) rb(32)
  if (r == 5) return "40c10f19" w(addr()) w(hx(rnd(5000), 4))
  if (r == 6) return "42966c68" w(hx(rnd(5000), 4))
  return rb(rnd(68))
}
function dtok() { return rnd(10) < 7 ? substr(TOK[2], 3) : tok() }
function pair() { return rnd(10) < 8 ? (rnd(2) ? w(substr(TOK[1], 3)) w(substr(TOK[2], 3)) : w(substr(TOK[2], 3)) w(substr(TOK[1], 3))) : w(tok()) w(tok()) }
function dexcall(   r) {
  r = rnd(9)
  if (r <= 1) { po++; return "63813125" w(dtok()) amt() w(hx(rnd(2), 1)) (rnd(3) ? tick0() : tick()) }
  if (r == 2) { po++; return "922828f1" w(dtok()) amt() w(hx(rnd(2), 1)) tick() tick() }
  if (r == 3) return (rnd(4) ? "81649d06" : "928b0e7f") w(hx(po > 0 && rnd(4) ? po - rnd(po < 30 ? po : 30) : rnd(40) + 1, 4))
  if (r == 4) return "f8856c0f" pair() w(hx(rnd(300000000), 8)) w(hx(rnd(10), 1))
  if (r == 5) return "f0122b75" pair() w(hx(rnd(300000000), 8)) w(hx(400000000 + rnd(100000000), 8))
  if (r == 6) return "08fab167" w(dtok()) w(hx(rnd(200000000), 8))
  if (r == 7) return "9ccb0744" w(tok())
  return SEL[rnd(NS) + 1] args(rnd(5))
}
function kccall(   r) {
  r = rnd(8)
  if (r == 0) return "980a6025" w(addr()) w(hx(rnd(3), 1)) w(hx(rnd(4000000000), 8)) word() w("a0") w("0")
  if (r == 1) return "980a6025" w(akx()) w(hx(rnd(4) ? 0 : rnd(3), 1)) w(rnd(4) ? "f485f800" : hx(rnd(4000000000), 8)) w(hx(rnd(2), 1)) w("a0") w("1") w(tok()) w(lim())
  if (r == 2) return "5ae7ab32" w(rnd(4) ? akx() : addr())
  if (r <= 4) return "cbbb4480" w(rnd(4) ? akx() : addr()) w(tok()) (rnd(4) ? w(lim()) : word())
  if (r == 5) return "cbbb4480" w(addr()) w(tok()) word()
  return "54063a55" args(rnd(6))
}
function code(   s, n, r) {
  s = ""; n = rnd(12)
  while (n-- > 0) {
    r = rnd(12)
    if (r == 0) s = s "60" hx(rnd(256), 2) "60" hx(rnd(8), 2) "55"
    else if (r == 1) s = s "60" hx(rnd(8), 2) "5450"
    else if (r == 2) s = s "60" hx(rnd(64), 2) "6000" hx(160 + rnd(3), 2)
    else if (r == 3) s = s "6000600060006000600073" tok() "61ffff" "f150"
    else if (r == 4) s = s "6000600060446000600073" substr(DEX, 3) "61ffff" "f150"
    else if (r == 5) s = s "600060006000f050"
    else if (r == 6) s = s "5b"
    else if (r == 7) s = s "60" hx(rnd(40), 2) "56"
    else if (r == 8) s = s rb(rnd(4) + 1)
    else if (r == 9) s = s "5a50" "43" "50" "4250"
    else if (r == 10) s = s "6020600060003960206000f3"
    else s = s "60" hx(rnd(32), 2) "60" hx(rnd(32), 2) "01" "60" hx(rnd(8), 2) "55"
  }
  r = rnd(4)
  return s (r == 0 ? "00" : r == 1 ? "60206000f3" : r == 2 ? "60006000fd" : "fe")
}
function gas(base,   r) { r = rnd(10); if (r < 6) return base + 1200000; if (r < 8) return base + rnd(30000); return base + 2000000 + rnd(4000000) }
function hdr(base) { if (rnd(4) == 0) { NK = "max"; VB = b + 1 + rnd(20); G = gas(base - 260000) } else { NK = nk++; VB = 0; G = gas(base) } }
function fee(   ft) { ft = rnd(16); return ft < 5 ? "-" : ft < 15 ? TOK[ft % 2 + 1] : TOK[rnd(2) + 3] }
function tx(ki, to, d, ft) { hdr(560000); print "T", KEY[ki], 1337, NK, 0, 1000000000, 40000000000, G, ft, VB, to, 0, "0x" d }
function sc() { return SC[rnd(3) + 1] }
function scdata(deep,   s, r) {
  s = w(hx(rnd(10) < 8 ? rnd(8) : 128 + rnd(8), 2)) w(hx(rnd(100000), 5))
  if (!deep) return s
  r = rnd(5)
  if (r == 0) return s
  if (r == 1) return s w(substr(sc(), 3)) scdata(0)
  if (r == 2) return s w(tok()) tipcall()
  if (r == 3) return s w(substr(DEX, 3)) dexcall()
  return s w(substr(KC, 3)) kccall()
}
function lim() { return rnd(3) == 0 ? hx(1000000000 + rnd(1000000000), 8) : hx(2000 + rnd(20000), 5) }
function akx() { return AKA[rnd(3) + 1] }
BEGIN {
  H = "0123456789abcdef"; st = seed % 2147483646 + 1; for (i = 0; i < 5; i++) rnd(2)
  split("47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a 8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba 92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e 4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356 dbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97", KEY, " ")
  CK = "2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6"
  NA = split("0x15d34aaf54267db7d7c367839aaf71a00a2c6a65 0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc 0x976ea74026e726554db657fa54763abd0c3a0aa9 0x14dc79964da2c08b23698b3d3cc7ca32193d9955 0x23618e81e3f5cdf7f54c3d65f7fbc0abf5b21e8f 0xa0ee7a142d267c1f36714e4a8f75612f20a79720 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 0xdec0000000000000000000000000000000000000 0x0000000000000000000000000000000000000001", ADDR, " ")
  split("0x20c0000000000000000000000000000000000000 0x20c0000000000000000000000000000000000001 0x20c0000000000000000000000000000000000002 0x20c0000000000000000000000000000000000003", TOK, " ")
  split("pathUSD AlphaUSD BetaUSD ThetaUSD", NAME, " ")
  split("0x700b6a60ce7eaaea56f065753d8dcb9653dbad35 0xa15bb66138824a1c7167f5e85b957d04dd34e468 0xb19b36b1456e65e3a6d514d3f715f204bd59f431", SC, " ")
  split("711f20535eaf25046ee4202873fb0c5ca7af2119fe80e91732fd3ffd7b9b1880 ffed51797a7ea3ef4bf8cfd43c36fe41f1d0e382031132880acc28b72f8b28ab 64f8a70571444505637729afe8f78e3cae37bcb7dbdffa37aadfca231a24789f", AK, " ")
  split("550a5284687c64d014a2f81f18d55a0d2e742ad8 5ce6c54b4450c3172e9f9d3c788141efcbd696d4 f370ec22283886ff3d351e9f0f4fe285cf49dd98", AKA, " ")
  for (i = 1; i <= 3; i++) { ADDR[++NA] = SC[i]; ADDR[++NA] = "0x" AKA[i] }
  INIT = "604b80600b6000396000f3600035600716805460203501905560003560206000a136606011603a576060360360606000376000600060603603600060006040355af16008555b600035608016604557005b60006000fd"
  NS = split("e7c98f1a 1576fa0e 2a58b330 cd27ca82 f7888aec a1634b14 6882a888 46ca626b c33f59d3 40bf2aa4", SEL, " ")
  NG = split("0x000000000022d473030f116ddee9f6b43ac78ba3 0xca11bde05977b3631167028862be2a173976ca11 0x914d7fec6aac8cd542e72bca78b30650d45643d7 0x4e59b44847b379578588920ca78fbf26c0b4956c 0x5a4d000000000000000000000000000000000000 0x403c000000000000000000000000000000000000 0x1234567890abcdef1234567890abcdef12345678", GEN, " ")
  FAC = "0x8ce361602b935680e8dec218b820ff5056beb7af"
  FINIT = "61003780600c6000396000f36020360360206000376000356020360360006000f5506000356001016020360360006000f55060003561010016603157005b60006000fd"
  DEX = "0xdec0000000000000000000000000000000000000"; KC = "0xaaaaaaaa00000000000000000000000000000000"; FM = "0xfeec000000000000000000000000000000000000"
  cn = 0; nk = 1 + rnd(1000000) * 1000; po = 0
  st2 = seed % 2147483646 + 7; ep = 0
  if (fk == 1) {
    q = int(nb / 3); if (q < 1) q = 1
    f8 = 2 + rnd2(q); f11 = f8 + rnd2(q); f14 = f11 + rnd2(q)
    if (rnd2(2)) { ep = 3 + rnd2(4); f15 = "n" } else f15 = f14 + rnd2(3)
    for (i = 12; i <= 19; i++) print "= V", i, (i < 15 ? f8 : i < 18 ? f11 : i == 18 ? f14 : f15)
    if (ep) print "= E", ep
  }
  for (b = 1; b <= nb; b++) {
    if (b == 1) {
      for (i = 0; i < 3; i++) print "E", CK, 1337, cn++, 1000000000, 40000000000, 1000000, "0x", 0, "0x" INIT
      if (cr > 0) print "E", CK, 1337, cn++, 1000000000, 40000000000, 1000000, "0x", 0, "0x" FINIT
      for (i = 2; i <= 4; i++) tx(1, DEX, "9ccb0744" w(substr(TOK[i], 3)), TOK[2])
      for (i = 1; i <= 3; i++) { NK = nk++; print "Z", KEY[i], 1337, NK, 0, 1000000000, 40000000000, 2000000, TOK[2], 0, TOK[2], 0, "0xa9059cbb" w(addr()) w(hx(rnd(5000), 4)), AKA[i], 4102444800, TOK[1], 5000000 + rnd(50000000), TOK[2], 20000 + rnd(50000) }
    }
    for (t = 0; t < nt; t++) {
      if (cr > 0 && rnd2(100) < cr) {
        q = rnd(5); sl = rnd(4) + (rnd(5) == 0 ? 256 : 0)
        ic = q == 0 ? "6001600055600260015500" : q == 1 ? "600160005533ff" : q == 2 ? "600160005560006000fd" : q == 3 ? "60005460010160015500" : "60" hx(rnd(255) + 1, 2) "60" hx(rnd(8), 2) "5533ff"
        tx(rnd(5) + 1, FAC, w(hx(sl, 4)) ic, fee()); continue
      }
      r = rnd(32); ki = rnd(5) + 1
      if (r >= 28 && r < 30) {
        d = code(); g = gas(800000 + 16 * length(d))
        if (r == 28) print "E", CK, 1337, cn, 1000000000, 40000000000, g, "0x", 0, "0x" d
        else print "L", CK, 1337, cn, 40000000000, g, "0x", 0, "0x" d
        cn++; continue
      }
      if (r >= 17 && r < 20) { tx(ki, sc(), scdata(1), fee()); continue }
      if (r >= 20 && r < 24) {
        i = rnd(8); i = i < 6 ? i % 3 + 1 : i - 2; j = (i <= 3 && rnd(5)) ? i : rnd(3) + 1
        q = rnd(6); if (q < 3) { to = TOK[rnd(2) + 1]; d = rnd(3) ? "a9059cbb" w(addr()) w(hx(rnd(20000), 5)) : tipcall() }
        else if (q == 3) { to = DEX; d = dexcall() } else if (q == 4) { to = sc(); d = scdata(1) } else { to = FM; d = "e7897444" w(tok()) }
        hdr(600000); print "K", AK[j], substr(ADDR[i], 3), (rnd(8) ? 4 : 3), 1337, NK, 0, 1000000000, 40000000000, G, (rnd(4) ? TOK[rnd(2) + 1] : fee()), VB, to, 0, "0x" d
        continue
      }
      if (r >= 24 && r < 26) {
        hdr(1300000); q = rnd(4)
        print "Z", KEY[ki], 1337, NK, 0, 1000000000, 40000000000, G, fee(), VB, TOK[rnd(4) + 1], 0, "0x" tipcall(), akx(), (q ? 4102444800 : 1 + rnd(2)), (rnd(4) ? substr(TOK[rnd(4) + 1], 3) : "-"), (rnd(3) ? 2000 + rnd(20000) : 1000000000 + rnd(1000000000))
        continue
      }
      if (r >= 26 && r < 28) {
        sp = rnd(5) + 1; tt = rnd(4) + 1; sg = rnd(8) ? ki : rnd(5) + 1; pn = PN[ki, tt] + (rnd(10) == 0)
        if (sg == ki && pn == PN[ki, tt]) PN[ki, tt]++
        v = rnd(100000); hdr(600000)
        print "Q", KEY[sp], 1337, NK, 0, 1000000000, 40000000000, G, fee(), VB, TOK[tt], KEY[sg], ADDR[ki], ADDR[sp], v, pn, (rnd(10) ? 99999999999 : 1), NAME[tt]
        if (rnd(2) && t + 1 < nt) { t++; tx(sp, TOK[tt], "23b872dd" w(substr(ADDR[ki], 3)) w(addr()) w(hx(rnd(v + 10), 5)), fee()) }
        continue
      }
      if (r == 14) {
        ft = tok(); tx(ki, FM, "e7897444" w(ft), fee())
        n = 1 + rnd(2); while (n-- > 0 && t + 1 < nt) { t++; tx(ki, TOK[rnd(4) + 1], "a9059cbb" w(addr()) w(hx(rnd(5000), 4)), "-") }
        continue
      }
      if (r < 6 || r >= 30) { to = TOK[rnd(4) + 1]; d = tipcall() }
      else if (r < 11) { to = DEX; d = dexcall() }
      else if (r < 13) { to = KC; d = kccall() }
      else if (r < 14) { to = FM; d = (rnd(2) ? "e7897444" : "b60d2ddb") w(tok()) }
      else if (r < 16) { to = GEN[rnd(NG) + 1]; d = rb(rnd(100)) }
      else { to = ADDR[rnd(NA) + 1]; d = rb(rnd(8)) }
      ft = fee()
      if (rnd(4) == 0) { nkey = "max"; vb = b + 1 + rnd(20); g = gas(300000) } else { nkey = nk++; vb = 0; g = gas(560000) }
      print "T", KEY[ki], 1337, nkey, 0, 1000000000, 40000000000, g, ft, vb, to, 0, "0x" d
    }
    if (rnd2(4) == 0) printf "= J {\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x%s\"]}\n", 900 + b, systx()
    if (ep && (b + 1) % ep == 0) { x = outcome((b + 1) / ep); if (rnd2(12) == 0) { print "= X 0x" substr(x, 1, 2 * (40 + rnd2(60))); print "P", b * 1000 - 500 }; print "= X 0x" x }
    else if (fk == 1 && rnd2(8) == 0) print "= X 0x" rb2(1 + rnd2(48))
    print "P", b * 1000
  }
}' > "$TMPDIR_DF/plan"
grep -v '^[P=] ' "$TMPDIR_DF/plan" | "$SIGN" > "$TMPDIR_DF/raw"
awk -v raw="$TMPDIR_DF/raw" '
  /^P / { print; next }
  /^= / { print substr($0, 3); next }
  { if ((getline x < raw) <= 0) exit 1
    printf "J {\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_sendRawTransaction\",\"params\":[\"%s\"]}\n", 1000 + NR, x }' "$TMPDIR_DF/plan"
