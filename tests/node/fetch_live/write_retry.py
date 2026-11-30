#!/usr/bin/env python3
"""Real fl_write/EAGAIN ABI regression; one child, no network, 3s deadline."""
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    child = None
    try:
        filled = 0
        for _ in range(256):
            try:
                filled += os.write(write_fd, b"x" * 4096)
            except BlockingIOError:
                break
        else:
            raise AssertionError("pipe did not fill within 1MiB")
        assert filled > 0
        deadline = time.monotonic() + 3
        child = subprocess.Popen([sys.argv[1], str(write_fd)], pass_fds=(write_fd,),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # The full pipe forces write(1 byte) to return EAGAIN. Do not
        # drain until that actual fl_write branch reaches the kernel.
        observed = False
        while time.monotonic() < deadline:
            assert child.poll() is None, "fixture exited before retry poll"
            row = Path(f"/proc/{child.pid}/syscall").read_text().split()
            if row and row[0] == "7":
                assert len(row) >= 4 and int(row[1], 0) != 0
                assert int(row[2], 0) == 0 and int(row[3], 0) == 10
                observed = True
                break
            time.sleep(0.001)
        assert observed, "did not observe zero-fd/10ms retry poll within deadline"
        data = bytearray()
        while len(data) < filled:
            data.extend(os.read(read_fd, filled - len(data)))
        assert data == b"x" * filled
        stdout, stderr = child.communicate(timeout=max(0.001, deadline - time.monotonic()))
        assert child.returncode == 0, (child.returncode, stdout, stderr)
        assert os.read(read_fd, 2) == b"!", "retry did not write exactly one byte"
        print("fetch_live: real EAGAIN zero-fd/10ms poll, unchanged 256-byte buffer, retry write passed")
    finally:
        if child is not None:
            if child.poll() is None:
                child.kill()
            child.communicate()
        os.close(read_fd)
        os.close(write_fd)


if __name__ == "__main__":
    main()
