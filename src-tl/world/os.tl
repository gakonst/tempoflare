// The OS world (tl0c/det.tl, docs/HILLCLIMB.md "Implemented: determinism"):
// the functions of rt.tl and sys.tl through which deterministic code
// reaches stdout, stdin, files, processes and arguments are declared as
// seams in rt.tl and sys.tl themselves (world rt, world os), so every
// program that links them has the OS world; the simulation world
// (src-tl/world/sim.tl) replaces what a simulated node uses. This file
// stays, empty, for the build lists that name it.
