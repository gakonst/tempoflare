#!/bin/sh
# Runs drivers/proto_dkg_reshare_enum.tl over every configuration in parallel
# parts and sums the per-part lines. Usage, from the repository root with tlc
# built: sh src-tl/drivers/proto_dkg_reshare_enum.sh <tlc> <parts> <jobs> <cfg>...
# where each cfg is no_fo_nn_fn_byzd_byzp_prevrev_flags_mutant.
set -u
TLC=$1; P=$2; J=$3; shift 3
cd src-tl || exit 2
$TLC build0 rt.tl proto/dkg_reshare.tl proto/mc.tl proto/mc_hooks.tl drivers/proto_dkg_reshare_enum.tl -o /tmp/rs_enum || exit 2
/tmp/rs_enum > /tmp/rs_enum_n4.out
echo "n4 crosscheck exit=$? $(tail -1 /tmp/rs_enum_n4.out)"
rm -rf /tmp/en && mkdir -p /tmp/en
for c in "$@"; do
  p=0
  while [ $p -lt $P ]; do echo "$c $p $P"; p=$((p+1)); done
done | xargs -P "$J" -L 1 sh -c 'a=$(echo "$0" | tr "_" " "); /tmp/rs_enum one $a $1 $2 > /tmp/en/$0.$1.out 2>&1; echo "exit=$?" >> /tmp/en/$0.$1.out'
for c in "$@"; do
  cat /tmp/en/$c.*.out | awk -v cfg="$c" '
    $1 == "enum" { n++; cl += $5; for (i = 0; i < 10; i++) cd[i] += $(23 + i);
      ok += $35; bz += $37; rv += $39; kn += $41; lk += $43;
      if ($45 > mr) mr = $45; if ($47 > mk) mk = $47; ov += $49 }
    $1 ~ /^exit=/ { if ($1 != "exit=0") bad++ }
    END { s = ""; for (i = 0; i < 10; i++) s = s " " cd[i];
      printf "TOTAL %s parts %d closes %d codes%s ok %d byzsel %d rev %d known %d leak %d maxrev %d maxknown %d over %d nonzero_exits %d\n",
        cfg, n, cl, s, ok, bz, rv, kn, lk, mr, mk, ov, bad + 0 }'
  grep -h '^   ex' /tmp/en/$c.*.out | sort -u | head -3
done
