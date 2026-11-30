#!/bin/sh
# rev_norm.sh < MODULE: the module without the out-of-gas check that opens
# P_rev (an op's failed metered read or host input is the call's result, not
# its declared revert). gen0 emits it in every module from that change and
# before it only with a keyed host input, so GEN0_BASELINE comparisons pass
# both through this filter and every other byte stays pinned. The @total
# marks gen0 adds to its proven helpers (P_rev, P_tsget, P_tsput, P_pfresh,
# P_rbit, P_risr, P_vwb, P_vis, P_vsp, P_vsn) are dropped too.
awk '
  /^(@once )?@total fn [A-Za-z0-9_]*_(rev|tsget|tsput|pfresh|rbit|risr|vwb|vis|vsp|vsn)\(/ { sub(/@total /, "") }
  /^fn [A-Za-z0-9_]*_rev\(e: u64\) -> u64 \{$/ { print; p = substr($2, 1, index($2, "_rev(") - 1); s = 1; next }
  s == 1 && $0 == "    if " p "_err != PcStatus.Ok {" { s = 2; next }
  s == 2 && $0 == "        return " p "_err;" { s = 3; next }
  s == 3 && $0 == "    }" { s = 0; next }
  s == 2 { print "    if " p "_err != PcStatus.Ok {" }
  s == 3 { print "    if " p "_err != PcStatus.Ok {"; print "        return " p "_err;" }
  { s = 0; print }'
