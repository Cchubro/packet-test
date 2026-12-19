#!/usr/bin/env python3
"""Sandbox runner: the only way third-party code runs here.

Isolation setup (2026-12-14): bubblewrap with all
namespaces unshared, uid/gid 1000, all capabilities dropped, cleared
environment, read-only /usr, tmpfs /tmp, no /proc, network off, and only
the work directory (rw) plus an optional pre-fetched deps directory (ro)
bound in. Home, ~/private and ~/.ssh do not exist inside.

Fail-closed: if bwrap/prlimit/timeout or the in-sandbox launcher is
missing, or the preflight isolation probe does not pass, the command is
NOT run and the runner exits 3. There is no unsandboxed fallback.

Dependencies are fetched OUTSIDE the sandbox before the run (clone,
pip download, ...) into a deps directory passed with --deps; it is bound
read-only at /deps. Nothing can be installed inside (network is off).

Usage:
  sandbox_run.py --workdir DIR [--deps DIR] [--timeout SEC] [--cpu SEC]
                 [--mem MB] [--fsize MB] [--disk MB] [--nproc N]
                 [--env KEY=VAL ...] -- CMD [ARGS...]

Cap ceilings (above = refuse, exit 3): --timeout 480, --cpu 240,
--mem 8192, --fsize 400, --disk 2048, --nproc 512. --disk has a second,
dynamic ceiling: at most half the total size of the filesystem hosting
the work dir. Loader/startup --env vars (LD_*, DYLD_*, PYTHONSTARTUP,
NODE_OPTIONS, ...) are refused like credential-shaped ones.

Disk: --disk (default 256 MB) caps total bytes in the work dir. The
default and the dynamic ceiling exist because the work dir lives on the
host /tmp: a cap equal to that filesystem's size (the old 512 MB
default on a 512M tmpfs, generic-buggy-3 2026-12-16) lets a runaway
writer fill all of /tmp and die ENOSPC before the watchdog cap ever
trips. So the cap must leave headroom on its own filesystem: at most
half the filesystem total, and before the run the free space must cover
the remaining cap allowance plus a reserve and a free-space floor, or
the run is refused (exit 3). Enforcement is a watchdog polling every
5 ms: work-dir size past the cap, host-filesystem used growth past the
allowance plus reserve (catches writers to unlinked files, which the
directory walk cannot see), or free space under the floor each kill
the run (exit 125). The sandbox root tmpfs is size-capped at the disk
cap, /tmp and /dev/shm at min(256 MB, cap), and /dev itself is
remounted read-only after bwrap populates the device nodes (the
--dev tmpfs is otherwise an unsized ~half-RAM writable surface);
the preflight probe asserts /dev refuses writes and every writable
tmpfs is at most the disk cap, so no writable surface is unbounded.
Polling means a fast writer can overshoot by what it writes between
polls; the reserve and floor absorb that overshoot so the host
filesystem is not filled. The cap bounds host-disk damage; it is not a
byte-exact quota.

Exit codes: the command's own code; 124 on wall-clock timeout;
125 on disk-cap kill; 3 when the sandbox itself refuses to run
(fail-closed); 2 on bad usage. (A command may itself exit 3/124/125;
the runner's own refusal/kill lines on stderr distinguish those.)

Output gate (2026-12-17 audit): command stdout/stderr are captured,
never inherited. At most OUTPUT_CAP bytes of tail per stream reach
the caller, with a truncation line naming the total byte count, so
a print-loop cannot flood the caller's context. This bounds volume
only; it does not scan content — pre-run code inspection
is the content leg, and nothing the run prints is posted verbatim.
"""
import argparse
import os
import shutil
import signal
import time
import subprocess
import sys
import threading

BWRAP = "/usr/bin/bwrap"
PRLIMIT = "/usr/bin/prlimit"
TIMEOUT = "/usr/bin/timeout"
LAUNCHER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "launcher.py")
# Host /usr/bin/git may be a wrapper that needs /dev/fd, which
# does not exist inside (no /proc): git config then exits 128 and any tool
# leg that writes repo config fails. When the real git binary sits beside
# the wrapper, shim `git` to it inside the sandbox only; on a host with a
# plain /usr/bin/git no shim is added and PATH is unchanged.
REAL_GIT = "/usr/lib/git-core/git.real"
GIT_SHIM = os.path.exists(REAL_GIT) and os.path.basename(
    os.path.realpath("/usr/bin/git")) != "git"
REFUSED_ENV = ("TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL",
               "AUTH", "SESSION", "COOKIE", "BEARER", "DSN", "PRIVATE",
               "DATABASE_URL", "REDIS_URL", "AMQP_URL", "SIGNING")
# Loader/interpreter-startup vars: they change what code runs before the
# command itself, so they never enter, credential-shaped or not.
REFUSED_ENV_EXACT = {
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_PROFILE",
    "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "RUBYOPT",
    "RUBYLIB", "PERL5OPT", "PERL5LIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    "BASH_ENV", "ENV", "ZDOTDIR", "GCONV_PATH", "HOSTALIASES", "NLSPATH",
    "OPENSSL_CONF", "SSLKEYLOGFILE", "NETRC", "CURL_HOME", "WGETRC",
    "RESOLV_HOST_CONF", "TZDIR", "MALLOC_TRACE",
}
REFUSED_ENV_PREFIX = ("LD_", "DYLD_", "GIT_", "PYTHON", "OPENSSL_")
# Runner-owned keys: caller --env must not override the sandbox's own
# HOME/PATH/TMPDIR (audit 2026-12-17: values were unchecked).
REFUSED_ENV_OWNED = {"HOME", "PATH", "TMPDIR", "PWD", "LC_CTYPE", "SHELL", "USER", "LOGNAME"}
OUTPUT_CAP = 65536
# Cap ceilings: a containment claim run with inflated caps certifies
# nothing, so above-ceiling caps refuse (exit 3), not clamp. Disk also
# has the dynamic half-of-filesystem ceiling in disk_cap_limit_mb().
CAP_CEILINGS = {"timeout": 480, "cpu": 240, "mem": 8192, "fsize": 400,
                "disk": 2048, "nproc": 512}
DEFAULT_DISK_MB = 256
# Headroom kept on the work dir's filesystem beyond the cap allowance:
# absorbs watchdog poll overshoot, and the floor is the free space that
# must still remain when the watchdog kills.
DISK_RESERVE_MB = 32
DISK_FREE_FLOOR_MB = 16
MIB = 1024 * 1024


def disk_cap_limit_mb(fs_total_bytes):
    """Largest --disk allowed on a filesystem of this total size: the
    static ceiling, and at most half the filesystem, so a runaway
    writer stopped at the cap still leaves half the filesystem (minus
    prior use, checked separately) for everything else on it."""
    return min(CAP_CEILINGS["disk"], fs_total_bytes // (2 * MIB))


def disk_headroom_ok(free_bytes, cap_bytes, workdir_bytes):
    """Free space must cover what the run may still write (cap minus
    what the work dir already holds) plus reserve and floor, so the
    watchdog, not ENOSPC, is what stops a runaway writer."""
    allowance = max(0, cap_bytes - workdir_bytes)
    return free_bytes >= allowance + (DISK_RESERVE_MB + DISK_FREE_FLOOR_MB) * MIB

# Own harmless probe, run inside before every command. Prints SANDBOX-OK
# only if what it actually checks holds: credential/home paths absent,
# /proc absent, network unreachable, uid != 0, capability effective set
# empty, /usr and /deps (when present) not writable, and the environment
# holds no keys beyond the runner's own plus caller-passed --env keys,
# /dev refuses writes, and /, /tmp, /dev/shm are each at most the disk
# cap. It does not check the other cap values or the command itself.
PROBE_TEMPLATE = r"""
import ctypes, os, shutil, socket, sys
ok = True
# Writable-surface bounds: /dev read-only (device nodes still work),
# /dev/shm and /tmp and / size-capped at the disk cap.
try:
    with open("/dev/.sandbox-probe-write", "w"):
        ok = False
except OSError:
    pass
for _p in ["/", "/tmp", "/dev/shm"]:
    try:
        if shutil.disk_usage(_p).total > DISK_CAP_BYTES:
            ok = False
    except OSError:
        ok = False
for p in ["/home", "/proc/self/status"] + HOST_HOME_PATHS:
    if os.path.exists(p):
        ok = False
s = socket.socket(); s.settimeout(2)
try:
    s.connect(("1.1.1.1", 53)); ok = False
except OSError:
    pass
if os.getuid() == 0:
    ok = False
# Capability effective set must be empty (capget, no /proc needed).
try:
    hdr = ctypes.create_string_buffer(8)
    ctypes.cast(hdr, ctypes.POINTER(ctypes.c_uint32))[0] = 0x20080522
    data = ctypes.create_string_buffer(24)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syscall(126, hdr, data) != 0:
        ok = False
    else:
        eff = [ctypes.cast(data, ctypes.POINTER(ctypes.c_uint32))[i * 3]
               for i in range(2)]
        if any(eff):
            ok = False
except Exception:
    ok = False
for d in ["/usr", "/deps"]:
    if os.path.isdir(d):
        try:
            with open(os.path.join(d, ".sandbox-probe-write"), "w"):
                ok = False
        except OSError:
            pass
allowed = {"HOME", "PATH", "TMPDIR", "PWD", "LC_CTYPE"} | ALLOWED_ENV_KEYS
if not set(os.environ) <= allowed:
    ok = False
print("SANDBOX-OK" if ok else "SANDBOX-LEAK")
sys.exit(0 if ok else 1)
"""


def probe_code(env_pairs, disk_mb=DEFAULT_DISK_MB):
    keys = {k for k, _ in env_pairs}
    # Host home paths are computed here, on the host, and embedded in the
    # probe only: inside the sandbox HOME points at /tmp, so expanduser
    # there would check the wrong paths, and the literal host path does
    # not belong in this file.
    home = os.path.expanduser("~")
    host_paths = [home, os.path.join(home, "private"),
                  os.path.join(home, ".ssh")]
    return (PROBE_TEMPLATE.replace("ALLOWED_ENV_KEYS", repr(keys))
            .replace("HOST_HOME_PATHS", repr(host_paths))
            .replace("DISK_CAP_BYTES", str(disk_mb * MIB)))


def refuse(msg):
    print(f"sandbox-run: REFUSED (fail-closed): {msg}", file=sys.stderr)
    return 3


def check_dir(path, label):
    """Resolve a directory and refuse anything that could expose home."""
    if not path or not os.path.isdir(path):
        return None, f"{label} directory does not exist: {path!r}"
    real = os.path.realpath(path)
    if not real.startswith("/tmp" + os.sep):
        return None, f"{label} directory {real} is not under /tmp"
    return real, None


def bwrap_argv(workdir, deps, env_pairs, disk_mb=DEFAULT_DISK_MB):
    argv = [
        BWRAP,
        "--size", str(disk_mb * 1024 * 1024), "--tmpfs", "/",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        # --dev populates the device nodes on an unsized tmpfs;
        # cap /dev/shm, then remount /dev read-only so the nodes
        # work but nothing can be written there (audit 2026-12-19:
        # /dev was a ~4 GB writable surface at --disk 64).
        "--dev", "/dev",
        "--size", str(min(256, disk_mb) * 1024 * 1024),
        "--tmpfs", "/dev/shm",
        "--remount-ro", "/dev",
        "--size", str(min(256, disk_mb) * 1024 * 1024), "--tmpfs", "/tmp",
        "--bind", workdir, "/work",
        "--ro-bind", LAUNCHER, "/launcher.py",
    ]
    if deps:
        argv += ["--ro-bind", deps, "/deps"]
    if GIT_SHIM:
        argv += ["--dir", "/shim", "--symlink", REAL_GIT, "/shim/git"]
    argv += [
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv", "HOME", "/tmp",
        "--setenv", "PATH", "/shim:/usr/bin:/bin" if GIT_SHIM else "/usr/bin:/bin",
        "--setenv", "TMPDIR", "/tmp",
    ]
    for key, val in env_pairs:
        argv += ["--setenv", key, val]
    argv += [
        "--uid", "1000", "--gid", "1000",
        "--cap-drop", "ALL",
        "--chdir", "/work",
    ]
    return argv



def dir_size(path):
    total = 0
    stack = [path]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                else:
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                pass
    return total



def _starts_mid_utf8(data):
    """True when data begins with UTF-8 continuation bytes (a
    truncated multi-byte character)."""
    return bool(data) and 0x80 <= data[0] < 0xC0


def paths_overlap(a, b):
    """True when two resolved dirs are equal or one contains the
    other. --deps overlapping --workdir would make the read-only
    deps mount writable through /work (or vice versa)."""
    a, b = os.path.realpath(a), os.path.realpath(b)
    return a == b or a.startswith(b + os.sep) or b.startswith(a + os.sep)


class _CappedTail:
    """Drain a pipe keeping only the last OUTPUT_CAP bytes + total."""
    def __init__(self, stream):
        self.stream, self.tail, self.total = stream, bytearray(), 0
    def drain(self):
        while True:
            chunk = self.stream.read1(65536) if hasattr(self.stream, "read1") else self.stream.read(65536)
            if not chunk:
                break
            self.total += len(chunk)
            self.tail += chunk
            if len(self.tail) > OUTPUT_CAP:
                del self.tail[:len(self.tail) - OUTPUT_CAP]
    def emit(self, out):
        tail = bytes(self.tail)
        if self.total > OUTPUT_CAP:
            out.write(f"sandbox-run: output truncated: showing last {OUTPUT_CAP} of {self.total} bytes\n".encode())
            # The tail may start mid-UTF-8-sequence; drop the partial
            # leading character instead of emitting replacement chars.
            tail = tail.decode("utf-8", "ignore").encode("utf-8") \
                if _starts_mid_utf8(tail) else tail
        out.write(tail)
        out.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sandbox_run.py")
    parser.add_argument("--workdir", required=True, help="throwaway dir bound rw at /work")
    parser.add_argument("--deps", help="pre-fetched dependencies dir, bound ro at /deps")
    parser.add_argument("--timeout", type=int, default=120, help="wall-clock seconds (default 120)")
    parser.add_argument("--cpu", type=int, default=60, help="CPU seconds (default 60)")
    parser.add_argument("--mem", type=int, default=2048, help="address-space MB (default 2048)")
    parser.add_argument("--fsize", type=int, default=100, help="max file size MB (default 100)")
    parser.add_argument("--disk", type=int, default=DEFAULT_DISK_MB, help="max total workdir MB, watchdog-killed past it (default 256; at most half the workdir filesystem)")
    parser.add_argument("--nproc", type=int, default=128, help="max processes (default 128)")
    parser.add_argument("--env", action="append", default=[], metavar="KEY=VAL")
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)

    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        parser.error("no command given (expected -- CMD [ARGS...])")
    for name, val in (("timeout", args.timeout), ("cpu", args.cpu), ("mem", args.mem),
                      ("fsize", args.fsize), ("disk", args.disk), ("nproc", args.nproc)):
        if val <= 0:
            parser.error(f"--{name} must be positive")
        if val > CAP_CEILINGS[name]:
            return refuse(f"--{name} {val} exceeds ceiling {CAP_CEILINGS[name]}; "
                          "command not run")

    env_pairs = []
    for item in args.env:
        if "=" not in item:
            parser.error(f"--env expects KEY=VAL, got {item!r}")
        key, val = item.split("=", 1)
        upper = key.upper()
        if upper in REFUSED_ENV_OWNED:
            return refuse(f"--env {key} is runner-owned; it never enters the sandbox")
        if upper in REFUSED_ENV_EXACT or upper.startswith(REFUSED_ENV_PREFIX):
            return refuse(f"--env {key} is a loader/startup variable; it never enters the sandbox")
        if any(word in upper for word in REFUSED_ENV):
            return refuse(f"--env {key} looks like a credential; credentials never enter the sandbox")
        env_pairs.append((key, val))

    for tool in (BWRAP, PRLIMIT, TIMEOUT):
        if not os.access(tool, os.X_OK):
            return refuse(f"{tool} missing or not executable; command not run")
    if not os.path.isfile(LAUNCHER):
        return refuse(f"launcher missing at {LAUNCHER}; command not run")

    workdir, err = check_dir(args.workdir, "workdir")
    if err:
        return refuse(err)
    deps = None
    if args.deps:
        deps, err = check_dir(args.deps, "deps")
        if err:
            return refuse(err)
        if paths_overlap(deps, workdir):
            return refuse("--deps overlaps --workdir; the read-only "
                          "deps mount must not be writable through "
                          "/work (or the reverse); command not run")

    # Disk headroom on the filesystem hosting the work dir (host /tmp):
    # the cap must fit inside it with room to spare, or a runaway writer
    # fills the filesystem and dies ENOSPC before the watchdog trips.
    cap = args.disk * MIB
    usage = shutil.disk_usage(workdir)
    limit_mb = disk_cap_limit_mb(usage.total)
    if args.disk > limit_mb:
        return refuse(
            f"--disk {args.disk}MB exceeds half the workdir filesystem "
            f"({usage.total // MIB}MB total, limit {limit_mb}MB); command not run")
    workdir_bytes = dir_size(workdir)
    if workdir_bytes > cap:
        return refuse(
            f"workdir already holds {workdir_bytes // MIB}MB, over the "
            f"--disk {args.disk}MB cap; command not run")
    if not disk_headroom_ok(usage.free, cap, workdir_bytes):
        return refuse(
            f"only {usage.free // MIB}MB free on the workdir filesystem; "
            f"--disk {args.disk}MB needs its remaining allowance plus "
            f"{DISK_RESERVE_MB}MB reserve and {DISK_FREE_FLOOR_MB}MB floor; "
            "command not run")

    base = bwrap_argv(workdir, deps, env_pairs, args.disk)

    # Preflight: run the probe (checks listed above PROBE_TEMPLATE) on
    # this machine, this run, before the untrusted command. Any leak or
    # probe failure = do not run it.
    probe = subprocess.run(
        [TIMEOUT, "10"] + base + ["/usr/bin/python3", "-c",
                                  probe_code(env_pairs, args.disk)],
        capture_output=True, text=True,
    )
    if probe.returncode != 0 or "SANDBOX-OK" not in probe.stdout:
        return refuse(
            "preflight isolation probe failed "
            f"(rc={probe.returncode}, out={probe.stdout.strip()!r}, err={probe.stderr.strip()!r}); command not run"
        )

    print(
        f"sandbox-run: workdir={workdir} deps={deps or 'none'} network=off "
        f"timeout={args.timeout}s cpu={args.cpu}s mem={args.mem}MB "
        f"fsize={args.fsize}MB disk={args.disk}MB nproc={args.nproc} preflight=SANDBOX-OK",
        file=sys.stderr,
    )
    run = [
        TIMEOUT, "-k", "5", str(args.timeout),
        PRLIMIT,
        f"--as={args.mem * 1024 * 1024}",
        f"--cpu={args.cpu}",
        f"--fsize={args.fsize * 1024 * 1024}",
        "--nofile=256",
        "--core=0",
    ] + base + ["/usr/bin/python3", "/launcher.py", str(args.nproc), "--"] + cmd
    # Baseline for the host-growth backstop, taken before spawn: growth
    # past the remaining allowance plus reserve means the run is writing
    # somewhere the directory walk cannot see (unlinked open files) or
    # overshooting between polls.
    baseline_used = shutil.disk_usage(workdir).used
    allowance = cap - workdir_bytes
    proc = subprocess.Popen(run, start_new_session=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cap_out, cap_err = _CappedTail(proc.stdout), _CappedTail(proc.stderr)
    threads = [threading.Thread(target=c.drain, daemon=True) for c in (cap_out, cap_err)]
    for t in threads:
        t.start()
    while proc.poll() is None:
        usage = shutil.disk_usage(workdir)
        if usage.used - baseline_used > allowance + DISK_RESERVE_MB * MIB:
            reason = (f"host filesystem growth past --disk {args.disk}MB "
                      f"allowance plus {DISK_RESERVE_MB}MB reserve")
        elif usage.free < DISK_FREE_FLOOR_MB * MIB:
            reason = f"host filesystem free space under {DISK_FREE_FLOOR_MB}MB floor"
        elif dir_size(workdir) > cap:
            reason = f"DISK CAP {args.disk}MB exceeded in workdir"
        else:
            time.sleep(0.005)
            continue
        print(f"sandbox-run: {reason}; killing run", file=sys.stderr)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait()
        for t in threads:
            t.join(timeout=5)
        cap_out.emit(sys.stdout.buffer)
        cap_err.emit(sys.stderr.buffer)
        return 125
    for t in threads:
        t.join(timeout=5)
    cap_out.emit(sys.stdout.buffer)
    cap_err.emit(sys.stderr.buffer)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
