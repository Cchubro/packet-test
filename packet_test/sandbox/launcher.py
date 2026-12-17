#!/usr/bin/env python3
"""In-sandbox launcher: sets RLIMIT_NPROC, then execs the command.

RLIMIT_NPROC cannot be applied by the outer prlimit (it makes bwrap fail
to create namespaces), so this trusted launcher applies it from inside,
before any untrusted code runs. Usage: launcher.py NPROC -- CMD [ARGS...]
"""
import os
import resource
import sys


def main():
    nproc = int(sys.argv[1])
    cmd = sys.argv[3:] if sys.argv[2:3] == ["--"] else sys.argv[2:]
    if not cmd:
        print("launcher: no command", file=sys.stderr)
        return 2
    resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
    os.execvp(cmd[0], cmd)
    return 127  # unreachable; execvp raises on failure


if __name__ == "__main__":
    sys.exit(main())
