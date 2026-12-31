#!/usr/bin/env python3
"""OPD2405 MultiRoot - unified entry point.

OPPO Pad 3 (OPD2405 / OP6159L1, Android 16, 6.1.157-android14-11) temporary
root.  Dispatches to the existing per-CVE host orchestrators in this repo:

    python main.py list
    python main.py cve-2026-98260 fake resukisu --reboot-on-fail --retry 3
    python main.py cve-2026-98260 root
    python main.py cve-2026-99491 fake resukisu
    python main.py cve-2026-53361 fake resukisu
    python main.py cve-2026-53361 root

    python main.py cve-2026-98260 fake --manager com.resukisu.resukisu
    python main.py cve-2026-53361 probe --dry-run

Arguments:
    <cve>        cve-2026-98260 | cve-2026-99491 | cve-2026-53361
                 (aliases: 98260, 99491, 53361, ...)
    <mode>       module mode; default: 98260 -> root, 99491/53361 -> fake
    [manager]    optional positional SU manager alias or package name
                 (same as --manager; e.g. resukisu, kernelsu, sukisu, ...)
    ...          every remaining flag is forwarded to the module unchanged
                 (--manager, --serial, --adb, --retry, --reboot-on-fail,
                  --clean, --dry-run, --timeout, --seconds, --list)

Exit code is the module's exit code.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

TARGETS = {
    "cve-2026-98260": {
        "title": "CVE-2026-98260 (POSIX CPU timer UAF / Timer chain)",
        "module": ROOT / "CVE-2026-98260" / "cve98260.py",
        "modes": ["root", "fake", "probe", "ids", "leak"],
        "default_mode": "root",
        "manager": True,
        "examples": [
            "python main.py cve-2026-98260 root",
            "python main.py cve-2026-98260 fake resukisu --reboot-on-fail --retry 3",
            "python main.py cve-2026-98260 probe --dry-run",
        ],
    },
    "cve-2026-99491": {
        "title": "CVE-2026-99491 (Wacom HID UAF / uhidroot chain)",
        "module": ROOT / "CVE-2026-99491" / "cve99491.py",
        "modes": ["fake", "root", "run"],
        "default_mode": "fake",
        "manager": True,
        "examples": [
            "python main.py cve-2026-99491 fake resukisu",
            "python main.py cve-2026-99491 fake resukisu --reboot-on-fail --retry 3 --clean",
        ],
    },
    "cve-2026-53361": {
        "title": "CVE-2026-53361 (AF_UNIX GC / oob_skb UAF safegate + cred write)",
        "module": ROOT / "CVE-2026-53361" / "cve53361.py",
        "modes": ["fake", "root", "probe"],
        "default_mode": "fake",
        "manager": True,
        "examples": [
            "python main.py cve-2026-53361 fake resukisu",
            "python main.py cve-2026-53361 fake resukisu --reboot-on-fail --retry 3 --clean",
            "python main.py cve-2026-53361 root",
            "python main.py cve-2026-53361 probe --dry-run",
        ],
    },
}

ALIASES = {
    "98260": "cve-2026-98260",
    "cve98260": "cve-2026-98260",
    "cve_2026_98260": "cve-2026-98260",
    "cve-2026-98260": "cve-2026-98260",
    "99491": "cve-2026-99491",
    "cve99491": "cve-2026-99491",
    "cve_2026_99491": "cve-2026-99491",
    "cve-2026-99491": "cve-2026-99491",
    "53361": "cve-2026-53361",
    "cve53361": "cve-2026-53361",
    "cve_2026_53361": "cve-2026-53361",
    "cve-2026-53361": "cve-2026-53361",
}


def norm(tok: str) -> str:
    return re.sub(r"[^a-z0-9]", "", tok.lower())


NORM_ALIASES = {norm(k): v for k, v in ALIASES.items()}


def usage(stream=sys.stdout) -> None:
    print(__doc__.strip(), file=stream)
    print("\nTargets:", file=stream)
    for cve, info in TARGETS.items():
        print(f"  {cve:16s} {info['title']}", file=stream)
        print(f"  {'':16s} modes: {', '.join(info['modes'])}"
              f"  (default: {info['default_mode']})", file=stream)
        print(f"  {'':16s} module: {info['module'].relative_to(ROOT)}", file=stream)


def cmd_list() -> int:
    print("OPD2405 MultiRoot targets")
    for cve, info in TARGETS.items():
        exists = "ok" if info["module"].exists() else "MISSING"
        print(f"  {cve:16s} {exists:8s} {info['module'].relative_to(ROOT)}")
        print(f"     {info['title']}")
        for ex in info["examples"]:
            print(f"     $ {ex}")
    return 0


def dispatch(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        usage()
        return 0
    if argv[0].lower() == "list":
        return cmd_list()

    cve = NORM_ALIASES.get(norm(argv[0]))
    if not cve:
        print(f"unknown target: {argv[0]}", file=sys.stderr)
        print("known targets: " + ", ".join(TARGETS), file=sys.stderr)
        return 2
    info = TARGETS[cve]
    rest = argv[1:]

    mode = info["default_mode"]
    idx = 0
    if rest and not rest[0].startswith("-"):
        cand = rest[0].lower()
        if cand not in info["modes"]:
            print(f"unknown mode for {cve}: {rest[0]}", file=sys.stderr)
            print(f"valid modes: {', '.join(info['modes'])}", file=sys.stderr)
            return 2
        mode = cand
        idx = 1
    elif rest and rest[0] in ("-h", "--help"):
        # module-level help
        idx = 0
    elif rest and rest[0] == "--list":
        idx = 0

    manager = None
    # optional positional manager right after the mode (before any flag)
    while idx < len(rest) and not rest[idx].startswith("-"):
        if manager is None:
            manager = rest[idx]
        idx += 1
    passthrough = rest[idx:]

    module = info["module"]
    if not module.exists():
        print(f"module missing: {module}", file=sys.stderr)
        return 2

    cmd = [sys.executable, str(module)]
    # `--help` / `--list` are top-level module flags, not positional modes
    if passthrough and passthrough[0] in ("-h", "--help", "--list"):
        cmd += passthrough
    else:
        cmd.append(mode)
        if manager and info["manager"]:
            cmd += ["--manager", manager]
        cmd += passthrough

    print(f"[main] {cve} -> {Path(module).relative_to(ROOT)}", flush=True)
    print("[main] $ " + " ".join('"' + c + '"' if " " in c else c for c in cmd[1:]),
          flush=True)
    return subprocess.call(cmd, cwd=str(ROOT))


def main() -> int:
    return dispatch(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
