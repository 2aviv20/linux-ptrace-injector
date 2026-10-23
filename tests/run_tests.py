#!/usr/bin/env python3
"""
Integration test runner for the ptrace injector.

For every (target, mode) pair it: starts a fresh target, verifies it is alive,
runs the injector once with --test-output, parses the structured
TEST:<STAGE>:<RESULT> lines, checks the target's state, then terminates the
target's whole process group. Results are printed as aligned tables with full
injector output preserved for failures.

Standard library only. Run from the project root:

    python3 tests/run_tests.py
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import time
import unicodedata

# --------------------------------------------------------------------------
# Configuration (paths are relative to the project root / CWD).
# --------------------------------------------------------------------------
INJECTOR = "./bin/injector"
SHELLCODE = "./bin/payload.bin"
SHARED_OBJECT = "./bin/sharedObject.so"

STARTUP_DELAY = 0.3      # seconds to let a target settle before injecting
INJECTOR_TIMEOUT = 10    # seconds before a hung injector is killed
TERM_GRACE = 0.5         # seconds to wait after SIGTERM before SIGKILL

MODES = ("shellcode", "shared-object")

PAYLOAD_FOR_MODE = {
    "shellcode": SHELLCODE,
    "shared-object": SHARED_OBJECT,
}

# Ordered stage lists, authoritative for table columns. Each entry is
# (STAGE_NAME, short column header).
SHELLCODE_STAGES = [
    ("LOAD_PAYLOAD", "Load"),
    ("ATTACH", "Attach"),
    ("GET_REGISTERS", "Regs"),
    ("FIND_SYSCALL", "Syscall"),
    ("REMOTE_MMAP", "mmap"),
    ("WRITE_PAYLOAD", "Write"),
    ("WRITE_TRAP", "Trap"),
    ("PREPARE_REMOTE_CALL", "Call"),
    ("SET_REGISTERS", "SetRegs"),
    ("EXECUTE_PAYLOAD", "Execute"),
    ("RESTORE_REGISTERS", "Restore"),
    ("REMOTE_MUNMAP", "munmap"),
    ("DETACH", "Detach"),
]

SHARED_OBJECT_STAGES = [
    ("ATTACH", "Attach"),
    ("GET_REGISTERS", "Regs"),
    ("RESOLVE_DLOPEN", "Resolve"),
    ("REMOTE_MMAP", "mmap"),
    ("WRITE_PATH", "Path"),
    ("WRITE_TRAP", "Trap"),
    ("PREPARE_REMOTE_CALL", "Call"),
    ("SET_REGISTERS", "SetRegs"),
    ("REMOTE_DLOPEN", "dlopen"),
    ("RESTORE_REGISTERS", "Restore"),
    ("REMOTE_MUNMAP", "munmap"),
    ("DETACH", "Detach"),
]

STAGES_BY_MODE = {
    "shellcode": SHELLCODE_STAGES,
    "shared-object": SHARED_OBJECT_STAGES,
}

# The final stage that must be PASS for a successful run, per mode.
COMPLETION_STAGE = {
    "shellcode": "DETACH",
    "shared-object": "DETACH",
}

# Test targets. Extend this list to add targets. "alive_after" is True when the
# target is expected to still be running after a successful injection (set it
# False for intentionally short-lived targets). "expected" lets a target
# declare a failure as the expected outcome (e.g. a future ptrace-denied case).
TARGETS = [
    {
        "name": "target_single_thread",
        "path": "./bin/target_single_thread",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "target_multi_thread",
        "path": "./bin/target_multi_thread",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "target_fork",
        "path": "./bin/target_fork",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "target_signals",
        "path": "./bin/target_signals",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "target_signals",
        "path": "./bin/target_signals",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "target_signal_stress",
        "path": "./bin/target_signal_stress",
        "alive_after": True,
        "expected": {"shellcode": "PASS", "shared-object": "PASS"},
    },
    {
        "name": "glibc-dynamic",
        "path": "./bin/target_glibc_dynamic",
        "alive_after": True,
        "expected": {
            "shellcode": "PASS",
            "shared-object": "PASS",
        },
    },
    {
        "name": "glibc-static",
        "path": "./bin/target_glibc_static",
        "alive_after": True,
        "expected": {
            "shellcode": "PASS",
            "shared-object": "FAIL",
        },
    },
    {
        "name": "musl-dynamic",
        "path": "./bin/target_musl_dynamic",
        "alive_after": True,
        "expected": {
            "shellcode": "PASS",
            "shared-object": "FAIL",
        },
    },
    {
        "name": "musl-static",
        "path": "./bin/target_musl_static",
        "alive_after": True,
        "expected": {
            "shellcode": "PASS",
            "shared-object": "FAIL",
        },
    },
    {
        # Payload-failure test: a healthy target, but the injector is pointed at a
        # bad payload via a per-mode "payloads" override (flag.txt is neither valid
        # shellcode nor a loadable .so), so injection is expected to FAIL. The
        # target may not survive a bad payload, so it is not required to stay alive.
        "name": "bad-payload",
        "path": "./bin/target_single_thread",
        "alive_after": False,
        "payloads": {
            "shellcode": "./bin/flag.txt",
            "shared-object": "./bin/flag.txt",
        },
        "expected": {
            "shellcode": "FAIL",
            "shared-object": "FAIL",
        },
    },
]

TEST_LINE_RE = re.compile(r"^TEST:([A-Z_]+):(PASS|FAIL|SKIP)$")

# Color emoji for high visibility; unknown values get none. These are
# double-width glyphs, so display_width()/pad() below keep the tables aligned.
ICONS = {"PASS": "✅", "FAIL": "❌", "SKIP": "⏭"}  # ✅ ❌ ⏭


def with_icon(value):
    """Prefix a verdict with its icon, e.g. 'PASS' -> '✅ PASS'."""
    icon = ICONS.get(value)
    return "%s %s" % (icon, value) if icon else value


def display_width(text):
    """Terminal column width of a string, accounting for wide/zero-width glyphs
    (emoji render as two columns; combining marks and variation selectors as
    zero) so emoji cells still line up under ljust-style padding."""
    width = 0
    for ch in text:
        if ch == "️" or unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def pad(text, width):
    """Left-justify by display width rather than character count."""
    return text + " " * max(0, width - display_width(text))


# --------------------------------------------------------------------------
# Target process lifecycle
# --------------------------------------------------------------------------
def start_target(target):
    """Start a target in its own session (process group) and return the Popen.

    stdin is a pipe so targets that read stdin block instead of hitting EOF;
    stdout/stderr are captured. Raises RuntimeError if it dies immediately.
    """
    proc = subprocess.Popen(
        [target["path"]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,  # new session: pgid == proc.pid, for group kill
    )
    time.sleep(STARTUP_DELAY)
    if proc.poll() is not None:
        out = _drain(proc)
        stop_target(proc)
        raise RuntimeError(
            "target '%s' exited before injection (code %s)\n%s"
            % (target["name"], proc.returncode, out)
        )
    return proc


def is_alive(proc):
    return proc.poll() is None


def _drain(proc):
    """Best-effort read of whatever the target has produced so far."""
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            data = proc.stdout.read()
            return data.decode("utf-8", "replace") if data else ""
    except Exception:
        pass
    return ""


def stop_target(proc):
    """Terminate the target and its whole process group, then reap it."""
    if proc.poll() is not None:
        _close_streams(proc)
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
        return

    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = None

    # Graceful: signal the group so forked children die too.
    _signal_group_or_proc(proc, pgid, signal.SIGTERM)
    try:
        proc.wait(timeout=TERM_GRACE)
    except subprocess.TimeoutExpired:
        _signal_group_or_proc(proc, pgid, signal.SIGKILL)
        try:
            proc.wait(timeout=TERM_GRACE)
        except subprocess.TimeoutExpired:
            pass

    _close_streams(proc)


def _signal_group_or_proc(proc, pgid, sig):
    try:
        if pgid is not None:
            os.killpg(pgid, sig)
        else:
            proc.send_signal(sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.send_signal(sig)
        except ProcessLookupError:
            pass


def _close_streams(proc):
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Injector execution and parsing
# --------------------------------------------------------------------------
def payload_for(target, mode):
    """Resolve the payload for a (target, mode): a per-target 'payloads'
    override if present, else the global default for the mode. This is what
    lets a specific test use a deliberately-bad payload."""
    return target.get("payloads", {}).get(mode, PAYLOAD_FOR_MODE[mode])


def run_injector(mode, pid, payload):
    """Run the injector once. Returns (exit_code, combined_output, error)."""
    cmd = [
        INJECTOR,
        "--" + mode,
        payload,
        str(pid),
        "--test-output",
    ]
    try:
        completed = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,  # preserve interleaved order
            timeout=INJECTOR_TIMEOUT,
            text=True,
            errors="replace",
        )
        return completed.returncode, completed.stdout or "", None
    except subprocess.TimeoutExpired as exc:
        partial = exc.output or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", "replace")
        return None, partial, "Injector timed out after %ss" % INJECTOR_TIMEOUT
    except FileNotFoundError:
        return None, "", "Injector not found: %s" % INJECTOR


def parse_test_output(output):
    """Parse TEST:<STAGE>:<RESULT> lines.

    Returns (stages_dict, parse_error). A stage repeated with a different
    meaning is reported as a parse error rather than silently overwritten.
    """
    stages = {}
    error = None
    for line in output.splitlines():
        match = TEST_LINE_RE.match(line.strip())
        if not match:
            continue  # ignore all non-structured output
        stage, result = match.group(1), match.group(2)
        if stage in stages and stages[stage] != result:
            error = "Duplicate stage %s (%s then %s)" % (
                stage, stages[stage], result
            )
        stages[stage] = result
    return stages, error


# --------------------------------------------------------------------------
# Result evaluation
# --------------------------------------------------------------------------
def determine_overall(result, alive_after_expected):
    """Compute 'PASS'/'FAIL' for a single (target, mode) result."""
    if result["error"]:
        return "FAIL"
    if result["exit_code"] != 0:
        return "FAIL"
    if result["parse_error"]:
        return "FAIL"
    if "FAIL" in result["stages"].values():
        return "FAIL"

    completion = COMPLETION_STAGE[result["mode"]]
    if result["stages"].get(completion) != "PASS":
        return "FAIL"

    # An unexpected target crash fails the test, unless this target is
    # intentionally short-lived.
    if alive_after_expected and not result["alive"]:
        return "FAIL"

    return "PASS"


def run_one(target, mode):
    """Run a single (target, mode) test end-to-end and build its result."""
    result = {
        "target": target["name"],
        "mode": mode,
        "pid": None,
        "exit_code": None,
        "overall": "FAIL",
        "alive": False,
        "stages": {},
        "parse_error": None,
        "output": "",
        "error": None,
    }

    # A target binary that was never built (e.g. musl variants without
    # musl-gcc) is an unavailable environment, not a failure: skip it.
    if not os.path.exists(target["path"]):
        result["overall"] = "SKIP"
        result["error"] = "target binary not built: %s" % target["path"]
        return result

    proc = None
    try:
        proc = start_target(target)
        result["pid"] = proc.pid

        exit_code, output, error = run_injector(
            mode, proc.pid, payload_for(target, mode)
        )
        result["exit_code"] = exit_code
        result["output"] = output
        result["error"] = error

        # Liveness is checked while the target is still running (before stop).
        result["alive"] = is_alive(proc)

        stages, parse_error = parse_test_output(output)
        result["stages"] = stages
        result["parse_error"] = parse_error

        result["overall"] = determine_overall(result, target["alive_after"])
    except FileNotFoundError as exc:
        # Binary exists but cannot exec (e.g. its dynamic loader is missing):
        # treat as an unavailable environment rather than a failure.
        result["error"] = "cannot execute target: %s" % exc
        result["overall"] = "SKIP"
    except RuntimeError as exc:
        result["error"] = str(exc)
        result["overall"] = "FAIL"
    finally:
        if proc is not None:
            stop_target(proc)

    return result


# --------------------------------------------------------------------------
# Table rendering
# --------------------------------------------------------------------------
def _cell(stages, stage_name):
    """Table value for a stage: PASS/FAIL/SKIP, or '-' when not reached."""
    return stages.get(stage_name, "-")


def print_table(title, mode, results):
    columns = STAGES_BY_MODE[mode]
    headers = ["Target", "Overall", "Alive"] + [short for _, short in columns]

    rows = []
    for res in results:
        if res["overall"] == "SKIP":
            alive_cell = "-"  # never started, so liveness is not applicable
        else:
            alive_cell = with_icon("PASS" if res["alive"] else "FAIL")
        row = [
            res["target"],
            with_icon(res["overall"]),
            alive_cell,
        ]
        row += [_cell(res["stages"], stage) for stage, _ in columns]
        rows.append(row)

    widths = [display_width(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], display_width(value))

    def fmt(cells):
        return "  ".join(pad(c, widths[i]) for i, c in enumerate(cells)).rstrip()

    line_width = sum(widths) + 2 * (len(widths) - 1)
    print(title)
    print("=" * line_width)
    print(fmt(headers))
    print("-" * line_width)
    for row in rows:
        print(fmt(row))
    print()


def print_failures(results):
    failed = [r for r in results if r["overall"] == "FAIL"]
    if not failed:
        return
    print("Failures")
    print("========")
    for res in failed:
        print()
        print("[%s / %s]" % (res["target"], res["mode"]))
        print("Exit code: %s" % res["exit_code"])
        print(
            "Target alive after injection: %s"
            % ("yes" if res["alive"] else "no")
        )
        if res["error"]:
            print("Error: %s" % res["error"])
        if res["parse_error"]:
            print("Parse error: %s" % res["parse_error"])
        print()
        print("Injector output:")
        print("----------------")
        print(res["output"].rstrip() or "(no output)")
    print()


# --------------------------------------------------------------------------
# CLI and orchestration
# --------------------------------------------------------------------------
def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Integration test runner for the ptrace injector."
    )
    parser.add_argument("--target", help="run only this target (by name)")
    parser.add_argument(
        "--mode",
        choices=["shellcode", "shared-object", "all"],
        default="all",
        help="run only this injection mode (default: all)",
    )
    return parser.parse_args(argv)


def select_targets(name):
    if name is None:
        return TARGETS
    chosen = [t for t in TARGETS if t["name"] == name]
    if not chosen:
        names = ", ".join(t["name"] for t in TARGETS)
        sys.exit("Unknown target '%s'. Known targets: %s" % (name, names))
    return chosen


def select_modes(mode):
    return list(MODES) if mode == "all" else [mode]


def main(argv):
    args = parse_args(argv)
    targets = select_targets(args.target)
    modes = select_modes(args.mode)

    results = []
    interrupted = False
    try:
        for target in targets:
            for mode in modes:
                print("[RUN] %s / %s" % (target["name"], mode))
                res = run_one(target, mode)
                results.append(res)
                pid = res["pid"] if res["pid"] is not None else "-"
                print(
                    "[%s] %s / %s (pid %s)\n"
                    % (with_icon(res["overall"]), target["name"], mode, pid)
                )
    except KeyboardInterrupt:
        interrupted = True
        print("\nInterrupted; cleaning up.", file=sys.stderr)

    # Per-mode summary tables.
    for mode, title in (
        ("shellcode", "Shellcode Injection"),
        ("shared-object", "Shared Object Injection"),
    ):
        mode_results = [r for r in results if r["mode"] == mode]
        if mode_results:
            print_table(title, mode, mode_results)

    print_failures(results)

    # Suite status: a SKIP (unavailable environment) is reported separately and
    # never fails the suite. Otherwise a test counts as a suite pass when its
    # actual overall matches the target's expected result for that mode.
    expected_by_name = {t["name"]: t["expected"] for t in TARGETS}
    passed = 0
    unexpected = 0
    skipped = 0
    for res in results:
        if res["overall"] == "SKIP":
            skipped += 1
            continue
        expected = expected_by_name[res["target"]][res["mode"]]
        if res["overall"] == expected:
            passed += 1
        else:
            unexpected += 1

    print("Summary")
    print("=======")
    print("Total tests: %d" % len(results))
    print("Passed:      %d" % passed)
    print("Failed:      %d" % unexpected)
    print("Skipped:     %d" % skipped)

    if interrupted:
        return 130
    return 0 if unexpected == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
