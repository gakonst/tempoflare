# hillclimb

The design is [docs/HILLCLIMB.md](../docs/HILLCLIMB.md): put the facts the
node's fast code relies on (footprints, commutativity, resource bounds,
binding times, cache generations, representation, places) into tempolang's
types, so the compiler derives the fast code from the spec and an agent can
hill-climb over schedules that are correct by construction.

- derive.py: a prototype that reads tl-ledger specs and prints, per op, the
  footprint (and whether calldata alone determines it), each state cell's
  algebra (read, delta, order, exact) and its read/write counts. Outside the
  build; it only reads files.

      python3 -I hillclimb/derive.py examples/tip20_core.tl examples/tip20.tl examples/fees.tl examples/precompiles/*.tl
      python3 -I hillclimb/derive.py --md ...   > hillclimb/facts.md

- facts.md: its output over every spec in examples/ at this branch's base.
- examples/: the proposed syntax. None of it compiles; each file says which
  section of the design it shows.
