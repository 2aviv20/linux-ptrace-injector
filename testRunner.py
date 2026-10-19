#!/usr/bin/env python3

import subprocess
import time
import re

INJECTOR = "./bin/injector"

def start_target(path):
    proc = subprocess.Popen(
        [path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    line = proc.stdout.readline()
    print(f"[target] {line.strip()}")

    match = re.search(r"PID:\s*(\d+)", line)

    if not match:
        proc.terminate()
        raise RuntimeError("Could not read target PID")

    return proc, int(match.group(1))


def run_injector(args):
    result = subprocess.run(
        [INJECTOR] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    stages = {}

    for line in result.stdout.splitlines():
        if line.startswith("TEST:"):
            _, stage, status = line.split(":")
            stages[stage] = status

    return result.returncode, stages, result.stdout


def stop_target(proc):
    if proc.poll() is None:
        proc.terminate()

        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_test(target, mode):
    proc, pid = start_target(target)

    try:
        if mode == "shellcode":
            args = [
                "--shellcode",
                "./bin/payload.bin",
                str(pid),
                "--test-output",
            ]

        elif mode == "shared-object":
            args = [
                "--shared-object",
                "./bin/sharedObject.so",
                str(pid),
                "--test-output",
            ]

        returncode, stages, output = run_injector(args)

        return {
            "target": target,
            "mode": mode,
            "returncode": returncode,
            "stages": stages,
            "output": output,
        }

    finally:
        stop_target(proc)


targets = [
    "./bin/target_multi_thread",
    "./bin/target_single_thread",
]

results = []

for target in targets:
    results.append(run_test(target, "shellcode"))
    results.append(run_test(target, "shared-object"))