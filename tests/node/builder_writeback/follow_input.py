#!/usr/bin/env python3
"""Group genesis witnesses for node_follow; never rewrite a block/header/root."""
import hashlib
import json
import sys
from pathlib import Path


def digest(lines):
    return hashlib.sha256(b"".join(lines)).hexdigest()


def assemble(input_path, build_path, output_path):
    original = Path(input_path).read_bytes().splitlines(keepends=True)
    built = Path(build_path).read_bytes().splitlines(keepends=True)
    config, witnesses, chain = [], [], []
    seen_x = False
    for line in original:
        p = line.split()
        if not p or p[0] == b"#":
            continue
        if p[0] == b"X":
            seen_x = True
        elif p[0] in (b"C", b"V", b"G"):
            if seen_x:
                raise ValueError("configuration after transactions")
            config.append(line)
        elif p[0] in (b"A", b"S"):
            if seen_x:
                raise ValueError("genesis witness after transactions")
            witnesses.append(line)
    original_witnesses = list(witnesses)
    in_chain = False
    for line in built:
        p = line.split()
        if not p:
            continue
        if p[0] in (b"B", b"R"):
            in_chain = True
            chain.append(line)
        elif p[0] in (b"A", b"S"):
            if in_chain:
                raise ValueError("non-genesis witness in builder output")
            witnesses.append(line)
    if len(chain) < 2 or chain[0].split()[:2] != [b"B", b"0"] or chain[1].split()[0] != b"R":
        raise ValueError("expected original B0/R0 at chain start")
    if sum(line.split()[:2] == [b"B", b"0"] for line in chain) != 1:
        raise ValueError("duplicate genesis block")
    accounts, slots = {}, {}
    duplicates = 0
    for line in witnesses:
        p = line.split()
        if p[0] == b"A":
            if len(p) != 5:
                raise ValueError("malformed A witness")
            address = p[1].lower()
            if address in accounts:
                if accounts[address].split()[2:] != p[2:]:
                    raise ValueError("conflicting duplicate A metadata")
                duplicates += 1
            else:
                accounts[address] = line
                slots[address] = []
    overwrites = identical = 0
    effective = {}
    for line in witnesses:
        p = line.split()
        if p[0] == b"S":
            if len(p) != 4 or p[1].lower() not in accounts:
                raise ValueError("malformed S witness or unknown S owner")
            address = p[1].lower()
            key = (address, p[2].lower())
            if key in effective:
                if effective[key] == p[3].lower():
                    identical += 1
                else:
                    overwrites += 1
            effective[key] = p[3].lower()
            slots[address].append(line)
    grouped = []
    for address, account in accounts.items():
        grouped.append(account)
        grouped.extend(slots[address])
    # All S records survive verbatim and their per-owner order stays input
    # then builder funding; the last write of each key is unchanged.
    before_s = [line for line in witnesses if line.split()[0] == b"S"]
    after_s = [line for line in grouped if line.split()[0] == b"S"]
    if sorted(before_s) != sorted(after_s):
        raise ValueError("storage witness multiset changed")
    after_effective = {(p[1].lower(), p[2].lower()): p[3].lower()
                       for line in after_s for p in [line.split()]}
    if effective != after_effective:
        raise ValueError("storage last-write semantics changed")
    output = [b"Q 1000000 1 1\n", *config, chain[0], *grouped, *chain[1:]]
    if [line for line in output if line.split()[0] in (b"B", b"R")] != chain:
        raise ValueError("block bytes/order changed")
    Path(output_path).write_bytes(b"".join(output))
    receipt = {"original_witness_records": len(original_witnesses),
               "builder_witness_records": len(witnesses) - len(original_witnesses),
               "unique_accounts": len(accounts), "identical_duplicate_A": duplicates,
               "S_records_before": len(before_s), "S_records_after": len(after_s),
               "effective_slot_keys": len(effective), "changed_value_overwrites": overwrites,
               "identical_slot_repeats": identical,
               "config_records": len(config), "config_sha256": digest(config),
               "BR_records": len(chain), "BR_sha256": digest(chain),
               "all_config_and_BR_bytes_preserved": True,
               "all_S_records_and_last_write_semantics_preserved": True,
               "input_witness_sha256": digest(witnesses),
               "output_witness_sha256": digest(grouped),
               "output_sha256": digest(output)}
    Path(str(output_path) + ".manifest.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: follow_input.py <signed-input> <builder-output> <follower-input>")
    assemble(*sys.argv[1:])
