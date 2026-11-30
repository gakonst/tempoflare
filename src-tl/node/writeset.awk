# Compares one block's write set, as the import driver prints it (x/y lines,
# state_store.tl), with fetch_state.sh's X/Y post-state lines for it.
# usage: awk -v B=<block> -f src-tl/node/writeset.awk <block vectors> <import output>
# Every Y slot's value must match (a slot the import left alone keeps its S
# prestate value), no other slot may change (EIP-2935 history writes aside:
# traces do not show system calls), and each X account's nonce and balance
# (and code hash for empty and 0xef code). V=1 names each difference on
# stderr. Prints "ok|FAIL <slots> <accounts> <bad> <rejects> <unavailable>";
# ok also needs gas, receipts root and bloom and no reject or unavailable step.
FNR == NR {
  if ($1 == "Y") { a = tolower($2); sub(/^0x/, "", a); y[a " " $3] = tolower($4); ny++ }
  if ($1 == "S") { a = tolower($2); sub(/^0x/, "", a); s[a " " $3] = tolower($4) }
  if ($1 == "X") { a = tolower($2); sub(/^0x/, "", a); xb[a] = tolower($3); xn[a] = $4; xc[a] = tolower($5); nx++ }
  next
}
function strip(h) { h = tolower(h); sub(/^0x/, "", h); sub(/^0+/, "", h); return h }
function diff(m) { bad++; if (V) print m > "/dev/stderr" }
$1 == "y" && $2 == B { o[$3 " " $4] = tolower($5) }
$1 == "x" && $2 == B { on[$3] = $5; ob[$3] = $6; oc[$3] = $7 }
/^blocks=/ { ok = ($0 ~ / executed=1 / && $0 ~ / gas_ok=1 / && $0 ~ / receipts_ok=1 /) }
/^unavailable/ { un = ($0 !~ /sender=0 state=0 exec=0 trie=0/) }
/^reject/ { rj++ }
END {
  bad = 0
  for (k in y) if (!(k in o) ? strip(y[k]) != strip(s[k]) : strip(o[k]) != strip(y[k])) diff("slot " k " reference=" y[k] " tl=" (k in o ? o[k] : "unwritten"))
  for (k in o) if (!(k in y) && substr(k, 1, 40) != "0000f90827f1c53a10cb7a02335b175320002935" && strip(o[k]) != strip(s[k])) diff("slot " k " tl=" o[k] " reference=unchanged")
  for (a in xn) {
    if (!(a in on) || on[a] != xn[a] || strip(ob[a]) != strip(xb[a])) diff("account " a " reference=" xn[a] "/" xb[a] " tl=" on[a] "/" ob[a])
    else if (xc[a] == "0x" && oc[a] != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470") diff("account " a " code")
    else if (xc[a] == "0xef" && oc[a] != "309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3") diff("account " a " code")
  }
  printf "%s %d %d %d %d %d\n", (ok && !un && rj == 0 && bad == 0) ? "ok" : "FAIL", ny + 0, nx + 0, bad, rj + 0, un + 0
}
