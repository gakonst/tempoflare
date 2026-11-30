#!/usr/bin/env python3
"""Explicit heavy-token gate. Preparing this file does not run the gate.

  python3 tests/node/pcvec/native_gate.py freeze --phase baseline --manifest /outside/tree/freeze.json
  python3 tests/node/pcvec/native_gate.py run --manifest /outside/tree/freeze.json --out /outside/tree/run --timeout 900

For a no-.git extracted PAX, add to freeze (optionally also run):
  --source-archive /outside/tree/source.tar --source-commit FULL40 --archive-sha256 FULL64
An optional --overlay-archive PATH --overlay-sha256 FULL64 is restricted
to these three reviewed pcvec runner/preparer files. No archive is extracted.
An inventory frozen on the hosted git tree can run without .git: every
in-scope file is verified, and actual git HEAD is crosschecked if present.

Use phase migration only AFTER regenerating pc_lg_tip403_registry.tl;
use final only AFTER parity, fallback removal, and a second regeneration.
No Rust/reference recording, signing, source generation, or filtered suite.
A pass covers active checked-in vectors ONLY, not complete TIP403 proof:
pending inputs, precise OOG boundaries and full-capacity real ABI need
separate reference-backed native gates before removing the fallback.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import signal
import subprocess
import sys
import tarfile
import time
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[3]
INPUTS = ["src-tl", "scripts", "seed/tlc", "tests", "examples/precompiles/tip403_registry.tl",
          "oracle/src", "oracle/evm-ref/src", "oracle/Cargo.toml", "oracle/Cargo.lock"]
INTERRUPTS = None


def git(*args):
    return subprocess.check_output(["git", "--no-pager", "-c", "core.fsmonitor=false", *args], cwd=ROOT, timeout=10)


def git_identity():
    if not (ROOT / ".git").exists():
        return None
    return {"head": git("rev-parse", "HEAD").decode().strip(),
            "branch": git("branch", "--show-current").decode().strip()}


def in_scope(name):
    return any(name == scope or name.startswith(scope + "/") for scope in INPUTS)


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def native_files():
    # Filesystem enumeration also works in an extracted PAX with no .git.
    # Include untracked/ignored files: unexpected native inputs fail closed.
    hashes = {}
    for scope in INPUTS:
        path = ROOT / scope
        if path.is_symlink():
            raise ValueError("symlink native input: " + str(path))
        paths = [path] if path.is_file() else path.rglob("*") if path.exists() else []
        for item in paths:
            if item.is_symlink():
                raise ValueError("symlink native input: " + str(item))
            if item.is_file():
                hashes[item.relative_to(ROOT).as_posix()] = digest_file(item)
    return dict(sorted(hashes.items()))


def archive_files(path, wanted_sha, prefix="", overlay=False):
    if not re.fullmatch(r"[0-9a-f]{64}", wanted_sha or "") or digest_file(path) != wanted_sha:
        raise ValueError("source/overlay archive SHA256 does not match")
    if prefix and (".." in PurePosixPath(prefix).parts or prefix.startswith("/")):
        raise ValueError("invalid archive prefix")
    prefix = prefix.rstrip("/")
    hashes = {}
    allowed = {"tests/node/pcvec/run.sh", "tests/node/pcvec/native_gate.py",
               "tests/node/pcvec/pending/prepare_tip403_migration.py"}
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError("unsafe archive member")
            name = name.as_posix()
            if prefix:
                if not name.startswith(prefix + "/"):
                    continue
                name = name[len(prefix) + 1:]
            if member.isdir():
                continue
            if overlay and name not in allowed:
                raise ValueError("overlay may contain reviewed pcvec runner files only: " + name)
            if not in_scope(name):
                continue
            if not member.isfile() or name in hashes:
                raise ValueError("non-regular/duplicate native archive member: " + name)
            with archive.extractfile(member) as stream:
                hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        pax_commit = archive.pax_headers.get("comment")
    return hashes, pax_commit


def archive_identity(args, files, expected_head=None):
    archive = getattr(args, "source_archive", None)
    commit = getattr(args, "source_commit", None)
    sha = getattr(args, "archive_sha256", None)
    overlay = getattr(args, "overlay_archive", None)
    overlay_sha = getattr(args, "overlay_sha256", None)
    if not any((archive, commit, sha, overlay, overlay_sha)):
        return None
    if not archive or not re.fullmatch(r"[0-9a-f]{40}", commit or "") or not sha:
        raise ValueError("archive mode requires --source-archive, --source-commit and --archive-sha256")
    if expected_head is not None and commit != expected_head:
        raise ValueError("declared archive commit differs from frozen/actual HEAD")
    files_in_archive, pax_commit = archive_files(Path(archive).resolve(), sha, getattr(args, "archive_prefix", ""))
    if pax_commit is not None and pax_commit.strip() != commit:
        raise ValueError("PAX comment differs from declared source commit")
    identity = {"kind": "source-archive", "commit": commit, "archive_sha256": sha,
                "archive_prefix": getattr(args, "archive_prefix", ""), "pax_commit": pax_commit,
                "commit_evidence": "PAX comment" if pax_commit else "explicit declaration; archive hash binds bytes"}
    if bool(overlay) != bool(overlay_sha):
        raise ValueError("overlay requires both archive and SHA256")
    if overlay:
        overlay_files, ignored = archive_files(Path(overlay).resolve(), overlay_sha, overlay=True)
        files_in_archive.update(overlay_files)
        identity["overlay_sha256"] = overlay_sha
        identity["overlay_files"] = sorted(overlay_files)
    if files != files_in_archive:
        raise ValueError("native file inventory differs from exact archive plus reviewed overlay")
    return identity


def verify_snapshot(frozen):
    current = snapshot(frozen["phase"])
    if current != {key: frozen.get(key) for key in current}:
        raise ValueError("source changed since freeze; freeze the reviewed source again")
    actual = git_identity()
    if actual is not None and actual["head"] != frozen["head"]:
        raise ValueError("actual git HEAD differs from frozen source identity")
    return actual


def outside(value):
    path = Path(value).expanduser().resolve()
    if path == ROOT or ROOT in path.parents:
        raise ValueError("manifest/output must be outside the source tree")
    return path


def snapshot(phase):
    hashes = native_files()
    compiler = ROOT / "seed/tlc"
    if not os.access(compiler, os.X_OK):
        raise ValueError("seed/tlc is not executable")
    generated = (ROOT / "src-tl/node/pc_lg_tip403_registry.tl").read_text()
    canonical = (ROOT / "examples/precompiles/tip403_registry.tl").read_text()
    dispatch = (ROOT / "src-tl/node/pc.tl").read_text()
    if "return tlg_tip403_registry_abi(caller20, inp, n);" not in dispatch:
        raise ValueError("pc.tl is not connected to the registry ABI")
    if phase in ("migration", "final"):
        for needle in ("fn tlg_tip403_registry_migrate_transfer_policy_ids(",
                       "if sel == 0xa783dc99", "= tlg_tip403_registry_migrate_transfer_policy_ids(a)"):
            if needle not in generated:
                raise ValueError("generated migration dispatcher not ready: " + needle)
        if "tokens: address[524288]" not in canonical:
            raise ValueError("canonical full migration bound changed")
    if phase == "final":
        sys_source = (ROOT / "src-tl/node/pc_sys.tl").read_text()
        if "node abi_group PA_TIP403 else" in canonical or "return np_tip403_rest(" in generated:
            raise ValueError("fallback remains in canonical/generated dispatch")
        for name in ("np_tip403_rest", "np_403_since", "np_403_migrate"):
            if "fn " + name + "(" in sys_source:
                raise ValueError("obsolete fallback function remains: " + name)
    fixtures = sorted((ROOT / "tests/node/pcvec").glob("*.txt"))
    inventory = {}
    for fixture in fixtures:
        labels = [line for line in fixture.read_text().splitlines() if line.startswith("case ")]
        ref = fixture.with_suffix(".ref")
        ref_lines = ref.read_text().splitlines()
        if not labels or labels != [line for line in ref_lines if line.startswith("case ")]:
            raise ValueError("reference labels incomplete/reordered: " + fixture.name)
        if fixture.read_text().splitlines().count("run") != len(labels) or ref_lines.count("end") != len(labels):
            raise ValueError("case terminators incomplete: " + fixture.name)
        inventory[fixture.name] = len(labels)
    if "registry.txt" not in inventory or not fixtures:
        raise ValueError("registry/full suite missing")
    return {"phase": phase, "files": hashes, "fixture_cases": inventory}


def freeze(args):
    manifest = outside(args.manifest)
    current = snapshot(args.phase)
    actual = git_identity()
    identity = archive_identity(args, current["files"], actual["head"] if actual else None)
    if identity is None and actual is None:
        raise ValueError("no .git: provide the explicit source archive/commit/SHA256 identity")
    current.update(format=2, head=actual["head"] if actual else identity["commit"],
                   branch=actual["branch"] if actual else None,
                   source_identity=identity or {"kind": "hosted-git", "commit": actual["head"]})
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with manifest.open("x") as stream:
        json.dump(current, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"Frozen {len(current['files'])} files; phase={args.phase}; NOT RUN")


class GateInterrupted(Exception):
    def __init__(self, signum):
        self.signum = signum
        super().__init__(f"interrupted by signal {signum}")


@contextmanager
def interrupt_handlers():
    global INTERRUPTS
    previous = INTERRUPTS
    state = previous if previous is not None else {"signum": 0}
    INTERRUPTS = state
    def interrupted(signum, frame):
        # Never inject asynchronous exceptions into spawn/cleanup/receipt.
        state["signum"] = state["signum"] or signum
    saved = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield state
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)
        INTERRUPTS = previous


def check_interrupt():
    if INTERRUPTS is not None and INTERRUPTS["signum"]:
        raise GateInterrupted(INTERRUPTS["signum"])


class OwnedTree:
    """Exclusive Linux subreaper; individual pidfds, never a PID/group kill.

    This supervisor must have no preexisting children and must spawn ONLY
    its one gate command while active. Adopted double-fork/setsid children
    then belong to this invocation even when their original parent exits.
    Only direct children (PPID == this still-live supervisor) are captured;
    cleanup kills/reaps parents and rescans to adopt deeper descendants.
    No numeric-PPID ancestry closure is used. Start times and repeated PPID
    checks validate pidfd acquisition; pidfds prevent target PID reuse.
    SIGKILL/host death cannot be
    handled; a missing/unclean receipt is never permission to release work.
    """
    def __init__(self):
        self.pid = os.getpid()
        self.proc = None
        self.previous = ctypes.c_int()
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.active = False

    @staticmethod
    def before(deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError("owned-process cleanup/monitor deadline")

    @staticmethod
    def read_stat(pid):
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return int(fields[1]), int(fields[19]), fields[0]
        except (FileNotFoundError, ProcessLookupError):
            return None

    def children(self, deadline):
        # Some Linux procfs mounts omit task/*/children. Scan /proc once,
        # not once per candidate, and fail closed if enumeration fails.
        # PPID == this living supervisor establishes direct ownership;
        # scan() rechecks PPID and start time around pidfd acquisition.
        for entry in Path("/proc").iterdir():
            self.before(deadline)
            if entry.name.isdecimal():
                pid = int(entry.name)
                row = self.read_stat(pid)
                if row is not None and row[0] == self.pid:
                    yield pid, row

    def start(self):
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            raise RuntimeError("Linux pidfd support is required")
        if next(self.children(time.monotonic() + 1), None) is not None:
            raise RuntimeError("supervisor has preexisting children; ownership is ambiguous")
        if self.libc.prctl(37, ctypes.byref(self.previous), 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "PR_GET_CHILD_SUBREAPER")
        if self.libc.prctl(36, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
        self.active = True

    def scan(self, deadline, sig=None, report=None):
        if self.proc is not None:
            self.proc.poll()  # Popen alone reaps its own direct child.
        live = []
        for pid, row in self.children(deadline):
            if row[2] == "Z":
                if self.proc is not None and pid == self.proc.pid:
                    self.proc.poll()
                else:
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        pass
                continue
            identity = {"pid": pid, "starttime": row[1]}
            live.append(identity)
            if sig is None:
                continue
            # Stream one pidfd at a time; a wide adopted set cannot exhaust
            # the supervisor's FD table before already-owned children die.
            self.before(deadline)
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                check = self.read_stat(pid)
                if check is not None and check[0] == self.pid and check[1] == row[1]:
                    self.before(deadline)
                    try:
                        signal.pidfd_send_signal(fd, sig)
                        report["kill" if sig == signal.SIGKILL else "term"] += 1
                    except ProcessLookupError:
                        pass
            finally:
                os.close(fd)
        return live

    def cleanup(self):
        # Record-only INT/TERM handlers remain installed during cleanup.
        # The cooperative six-second deadline is checked within enumeration
        # and before each acquisition/signal, not only between whole scans.
        deadline = time.monotonic() + 6
        kill_at = deadline - 5
        report = {"confirmed": False, "unexpected_survivors": False, "term": 0, "kill": 0,
                  "remaining": [], "error": ""}
        try:
            while True:
                sig = signal.SIGKILL if time.monotonic() >= kill_at else signal.SIGTERM
                live = self.scan(deadline, sig, report)
                if self.proc is not None and self.proc.returncode is not None and live:
                    report["unexpected_survivors"] = True
                report["remaining"] = live
                if not live and next(self.children(deadline), None) is None:
                    report["confirmed"] = True
                    break
                self.before(deadline)
                time.sleep(min(0.02, max(0, deadline - time.monotonic())))
        except BaseException as error:
            report["error"] = f"{type(error).__name__}: {error}"
        finally:
            # Never restore reparenting while a child might still survive.
            if report["confirmed"] and self.active:
                if self.libc.prctl(36, self.previous.value, 0, 0, 0) != 0:
                    report["confirmed"] = False
                    report["error"] = "could not restore child subreaper setting"
        return report


def run_owned(command, log, timeout, env):
    with interrupt_handlers():
        return _run_owned(command, log, timeout, env)


def _run_owned(command, log, timeout, env):
    tree = OwnedTree()
    result = {"returncode": None, "timed_out": False, "interrupted": False, "error": ""}
    try:
        check_interrupt()
        tree.start()
        check_interrupt()
        tree.proc = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + timeout
        while True:
            tree.scan(deadline)
            check_interrupt()
            if tree.proc.returncode is not None:
                result["returncode"] = tree.proc.returncode
                break
            if time.monotonic() >= deadline:
                result.update(returncode=124, timed_out=True)
                break
            time.sleep(0.02)
    except TimeoutError:
        result.update(returncode=124, timed_out=True)
    except (GateInterrupted, KeyboardInterrupt) as error:
        result.update(returncode=128 + getattr(error, "signum", signal.SIGINT), interrupted=True,
                      error=str(error))
    except BaseException as error:
        result.update(returncode=2, error=f"{type(error).__name__}: {error}")
    finally:
        result["cleanup"] = tree.cleanup() if tree.active else {"confirmed": True, "not_started": True}
    return result


def gate_environment():
    # Keep remote/wrapper identity variables, but prohibit remote builds and
    # inherited TL* switches/compiler seams. Forks come from each fixture.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("TL") and key not in (
               "EVM_REF", "NODE", "BUILD_REF", "UPDATE", "GEN0_BASELINE",
               "CRYPTO_DIR", "STORE_DIR", "EXEC_DIR", "PC_FILES", "STATE_FILES",
               "HANDLER_FILES", "FIN", "DRIVER", "KEEP_SRC", "CERT_FILES")}
    env["SHIPPY_REMOTE_BUILD"] = "0"
    return env


def gate_command():
    return ["sh", "tests/node/pcvec/run.sh", "seed/tlc"]


def run(args):
    out = outside(args.out)
    out.mkdir(parents=True, exist_ok=False)
    result = {"passed": False, "source_unchanged": False, "returncode": None,
              "coverage": "active checked-in pcvec only; not complete TIP403 migration proof",
              "cleanup": {"confirmed": True, "not_started": True}}
    with interrupt_handlers():
        try:
            check_interrupt()
            manifest = outside(args.manifest)
            frozen_bytes = manifest.read_bytes()
            frozen = json.loads(frozen_bytes)
            result.update(phase=frozen["phase"], manifest_sha256=hashlib.sha256(frozen_bytes).hexdigest())
            result["git_crosscheck"] = verify_snapshot(frozen)
            supplied_identity = archive_identity(args, frozen["files"], frozen["head"])
            result["source_identity"] = supplied_identity or frozen["source_identity"]
            if supplied_identity and frozen["source_identity"]["kind"] == "source-archive" and supplied_identity != frozen["source_identity"]:
                raise ValueError("supplied source/overlay archive differs from frozen identity")
            command = gate_command()
            result["command"] = command
            check_interrupt()
            result["cleanup"] = {"confirmed": False, "in_progress": True}
            with (out / "native.log").open("wb") as log:
                result.update(run_owned(command, log, args.timeout, gate_environment()))
            if frozen_bytes != manifest.read_bytes():
                raise ValueError("manifest changed during run")
            verify_snapshot(frozen)
            result["source_unchanged"] = True
            check_interrupt()
            expected = (f"files={len(frozen['fixture_cases'])} "
                        f"cases={sum(frozen['fixture_cases'].values())} failing_files=0")
            lines = (out / "native.log").read_text(errors="replace").splitlines()
            result.update(expected_summary=expected, last_line=lines[-1] if lines else "")
            cleanup = result["cleanup"]
            result["passed"] = (result["returncode"] == 0 and not result.get("error")
                                and cleanup["confirmed"] and not cleanup.get("unexpected_survivors")
                                and result["source_unchanged"] and bool(lines) and lines[-1] == expected)
        except BaseException as error:
            result.update(passed=False, error=f"{type(error).__name__}: {error}")
            if isinstance(error, (GateInterrupted, KeyboardInterrupt)):
                result["interrupted"] = True
        finally:
            # Post-run snapshot/read errors still leave a failure receipt.
            # Signal handlers still only record flags during atomic receipt.
            if INTERRUPTS["signum"]:
                result.update(passed=False, interrupted=True)
            result["release_safe"] = result["cleanup"]["confirmed"]
            tmp = out / "result.json.tmp"
            tmp.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
            tmp.replace(out / "result.json")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    prep = modes.add_parser("freeze")
    prep.add_argument("--phase", required=True, choices=("baseline", "migration", "final"))
    prep.add_argument("--manifest", required=True)
    prep.set_defaults(action=freeze)
    gate = modes.add_parser("run")
    gate.add_argument("--manifest", required=True)
    gate.add_argument("--out", required=True)
    gate.add_argument("--timeout", type=int, required=True, choices=range(1, 3601), metavar="1..3600")
    gate.set_defaults(action=run)
    for mode in (prep, gate):
        mode.add_argument("--source-archive", help="exact root-relative PAX/tar source archive; never extracted by this tool")
        mode.add_argument("--source-commit", help="full40 commit; checked against PAX comment/git where available")
        mode.add_argument("--archive-sha256", help="independently reviewed exact archive SHA256")
        mode.add_argument("--archive-prefix", default="", help="optional directory prefix inside source archive")
        mode.add_argument("--overlay-archive", help="optional reviewed overlay of the three pcvec runner/preparer files only")
        mode.add_argument("--overlay-sha256")
    args = parser.parse_args()
    try:
        return args.action(args) or 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("native gate: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
