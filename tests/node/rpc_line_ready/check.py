"""Independent byte-string oracle; the ELF contains the real follower driver."""
from itertools import product
from pathlib import Path
import re
import subprocess
import sys

binary, out = sys.argv[1], Path(sys.argv[2])
alphabet = b" \r\nx\x00"
maximum = 18446744073709551615
expected = bytearray()
for length in range(5):
    # The TL driver enumerates the first byte as the least-significant digit.
    for reverse in product(alphabet, repeat=length):
        text = bytes(reversed(reverse))
        positions = [*range(length + 2), maximum]
        for start in positions:
            for scan in positions:
                remaining = text[start:].lstrip(b" \r\n")
                first = len(text) - len(remaining) if start <= length else start
                ready = b"\n" in text[max(first, scan):]
                expected.extend((int(ready), 1))  # EOF always wins.
assert len(expected) == 71678
(out / "input").write_bytes(b"T" + expected)

for name, data, status in [
    ("exhaustive", b"T" + expected, 0),
    ("capacity-plus-one", b"C", 5),
    ("u64-length", b"M", 5),
    ("eof-capacity-plus-one", b"E", 0),
    ("eof-u64-length", b"F", 0),
]:
    result = subprocess.run([binary], input=data, capture_output=True, timeout=30)
    (out / (name + ".stdout")).write_bytes(result.stdout)
    (out / (name + ".stderr")).write_bytes(result.stderr)
    assert result.returncode == status, (name, result.returncode, status)
    assert not result.stderr, (name, result.stderr)
    if name == "exhaustive":
        assert re.fullmatch(rb"rpc_line_ready 71678 [0-9]+ 0\n", result.stdout), result.stdout
        print(result.stdout.decode(), end="")
    elif status == 0:
        assert result.stdout == b"rpc_line_ready eof 0\n", result.stdout
    else:
        assert not result.stdout, (name, result.stdout)
    print(f"rpc_line_ready {name}: exit {result.returncode}")
