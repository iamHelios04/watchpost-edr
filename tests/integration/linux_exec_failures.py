#!/usr/bin/env python3
"""Native failure paths using syscall restrictions on each lab child only."""

import argparse
import ctypes
import errno
import json
import os
import subprocess
import time
import uuid

# Linux UAPI enum bpf_cmd and libseccomp comparison / action constants.
BPF_MAP_LOOKUP_ELEM = 1
BPF_PROG_LOAD = 5
SCMP_CMP_EQ = 4
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000


class ArgCompare(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def restriction(syscall, arg=None, value=None, error=errno.EIO):
    seccomp = ctypes.CDLL("libseccomp.so.2")
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    seccomp.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                               ctypes.c_int, ctypes.c_uint,
                                               ctypes.POINTER(ArgCompare)]
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
    number = seccomp.seccomp_syscall_resolve_name(syscall.encode())
    assert number >= 0, f"libseccomp does not know {syscall}"
    comparison = None if arg is None else ArgCompare(arg, SCMP_CMP_EQ, value, 0)

    def apply():
        ctx = seccomp.seccomp_init(SCMP_ACT_ALLOW)
        if not ctx:
            raise RuntimeError("could not allocate the test filter")
        try:
            count = int(comparison is not None)
            ref = ctypes.byref(comparison) if count else None
            for result in [seccomp.seccomp_rule_add_array(ctx, SCMP_ACT_ERRNO | error,
                                                        number, count, ref), seccomp.seccomp_load(ctx)]:
                if result:
                    raise OSError(-result, "could not install the test filter")
        finally:
            seccomp.seccomp_release(ctx)

    return apply


def bpf_ids():
    result = {}
    for kind in ("map", "prog", "link"):
        raw = subprocess.check_output(["/usr/sbin/bpftool", "-j", kind, "show"], timeout=3)
        result[kind] = {obj["id"] for obj in json.loads(raw)}
    return result


def verify_case(binary, name, preexec, expected_stages, ready=False):
    argv = ["/usr/bin/setpriv", "--no-new-privs",
            "--bounding-set=-all,+bpf,+perfmon,+sys_ptrace", binary,
            "-duration", "2s", "-endpoint-id", str(uuid.uuid4())]
    before = bpf_ids()
    p = subprocess.run(argv, preexec_fn=preexec, capture_output=True, timeout=6)
    health = [json.loads(line) for line in p.stderr.splitlines()]
    assert p.returncode == 1 and health[-1]["state"] == "failed", name
    assert health[-1]["stage"] in expected_stages, (name, health[-1]["stage"])
    assert (health[0]["state"] == "running") == ready, name
    assert not health[-1]["reconciled"] and "kernel" not in health[-1], name
    if not ready:
        assert not p.stdout, name
    deadline = time.monotonic() + 2
    while True:
        after = bpf_ids()
        if not any(after[kind] - before[kind] for kind in after):
            break
        assert time.monotonic() < deadline, (name, "kernel resources retained")
        time.sleep(0.05)
    print(json.dumps({"case": name, "stage": health[-1]["stage"], "exit": p.returncode,
                      "ready": ready, "reconciled": False, "no_new_bpf_ids": True}), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    args = p.parse_args()
    ring_mmap_size = os.sysconf("SC_PAGESIZE") + 2 * 262144
    verify_case(args.binary, "program_load", restriction("bpf", 0, BPF_PROG_LOAD, errno.EACCES),
                {"verifier", "load"})
    verify_case(args.binary, "ring_mmap", restriction("mmap", 1, ring_mmap_size), {"ring_reader"})
    verify_case(args.binary, "attach", restriction("perf_event_open"), {"attach"})
    verify_case(args.binary, "counter_snapshot", restriction("bpf", 0, BPF_MAP_LOOKUP_ELEM),
                {"counters"}, ready=True)


if __name__ == "__main__":
    main()
