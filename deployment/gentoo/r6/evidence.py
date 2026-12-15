"""Offline r6 transcript verification. No authority to launch or release a VM."""
import re
from hashlib import sha256

from sofia.integration.protocol import ProtocolError

TERMS = ("dumb", "vt100", "linux", "xterm", "xterm-256color")
CPU = "178bfbfd 80002001 00000000 2193fbfd 00000007"
SERIAL = "a5cf1f78f712a6c1d53209d7f3e79608cefdc9f8f4c9fc18797d3875f2901bfd"
BINDING = "ab6a7621c8e3321e3b2fb3a35596f5bb3e8290584d28d7c80ba9d4f55003ac1f"
RESULT = "686d512a58213122e6d788b696f736d9e9a059e28980e4522427fe1741d7ab06"
IMAGE = "024ca069a0d7e5b526705b01120b3363bd830df52d5de07a064d31402f11e834"
INIT = "0ba759c36c17b1b9cf442bd1a057bc7e15257e4623cc3ad53e27c62439e1dba3"
KERNEL = "2757d70403ba6e959b071ccc478a620dfd834da093baf9837dd13f0dda307d76"
STATUS = re.compile(r"R6 STATUS exit=0 signal=0 user_us=([0-9]{1,9}) sys_us=([0-9]{1,9}) "
                    r"cpu_us=([0-9]{1,9}) rss_kib=([0-9]{1,9})")


def require(ok, reason):
    if not ok:
        raise ProtocolError(reason)


def groups(names):
    require(type(names) is list and len(names) == 62 and
            all(type(n) is str and n.isascii() and n.isidentifier() for n in names)
            and names == sorted(set(names)), "module inventory")
    order = names.copy()
    for left, right in (("_asyncio", "_codecs_cn"), ("_zoneinfo", "_bz2")):
        require(left in order and right in order, "module anchors")
        i, j = order.index(left), order.index(right)
        order[i], order[j] = order[j], order[i]
    return [order[i::5] for i in range(5)]


def transcript(raw, names):
    """Check ordered milestones, excluding timing hints and kernel log lines."""
    require(type(raw) is bytes and 0 < len(raw) <= 262144 and raw.endswith(b"\n"),
            "incomplete or oversized serial input")
    text = raw.replace(b"\r\n", b"\n").decode("ascii", "replace")
    require(not any(x in text.lower() for x in ("kernel panic", "invalid opcode",
            "segfault", "traceback (most recent call last)", "kernel bug", "fatal python")),
            "guest error")
    records = []
    for line in text.split("\n"):
        if "R5 " in line or "R6 " in line:
            require(line.startswith(("R5 ", "R6 ")), "misaligned record")
            if not line.startswith("R6 STEP "):
                records.append(line)
    it = iter(records)

    def expect(value):
        require(next(it, None) == value, "missing or unexpected record near " + value)

    def status():
        m = STATUS.fullmatch(next(it, ""))
        require(m, "child exit")
        user, system, cpu, rss = map(int, m.groups())
        require(user + system == cpu and cpu <= 8000000 and rss <= 524288, "child metrics")
        return {"cpu_us": cpu, "rss_kib": rss}

    for i in range(2):
        expect(f"R5 CPU {i} {CPU}")
    if records[2:3] == ["R6 RNG WAIT"]:
        expect("R6 RNG WAIT")
    rng = status()
    expect("R6 RNG READY")
    metrics = []
    for i, batch in enumerate(groups(names)):
        expect(f"R6 EXEC probe={i} cpu_limit_s=8 wall_limit_ms=10000")
        if i == 0:
            expect("R6 SQL OK")
        for name in batch:
            expect(f"R6 OK {i} {name}")
        expect("R6 TERM " + TERMS[i])
        metrics.append(status())
        expect(f"R5 PROBE {i} 0")
    expect("R5 DIAGNOSTIC END 0")
    require(next(it, None) is None, "trailing record")
    return {"rng": rng, "metrics": metrics, "imports": 62, "terms": list(TERMS),
            "serial_sha256": sha256(raw).hexdigest(), "execution_enabled": False,
            "independent_review": False, "production_enabled": False}


def compare(result, binding, claim, claim_hash):
    """Cross-check fields after the caller has verified the pinned raw hashes."""
    service = result["host_services"]
    obs = service["observed"]
    plan = result["prepared_plan"]
    require(result["trial_passed"] is True and result["qemu_invoked"] is True and
            result["vm_started"] is True and result["independent_review"] is False and
            result["production_enabled"] is False and result["vm_destruction_verified"] is False,
            "trial flags")
    require(all(service[k] is True for k in ("parent_empty", "slice_removed", "pidfd_exit"))
            and obs["diagnostic"] is True and type(obs["returncode"]) is int and
            obs["returncode"] == 0 and obs["serial"] == SERIAL, "termination")
    require(service["binding"] == BINDING and service["claim"] == binding["claim"] == claim_hash
            and binding["services"] == service["services"], "host binding")
    require(plan == claim["plan"] and plan["initrd"] == IMAGE and plan["kernel"] == KERNEL
            and plan["network"] is False and plan["host_shares"] is False
            and plan["host_memory_bytes"] == 2147483648 and plan["rng_gate_seconds"] == 45,
            "profile")
