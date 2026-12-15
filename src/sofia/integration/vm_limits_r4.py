"""Pure D5 watchdog replay over synthetic observations. No service or signal I/O."""
from dataclasses import dataclass, replace
from . import vm_acceptance as vm, vm_cgroup as cg, vm_manager
from .protocol import ProtocolError, integer
from .vm_initramfs import overlay, SCRIPTS
from .vm_guest_assets import canonical

NS = 10**9
LIMITS = dict(MemoryMax=2147483648, MemorySwapMax=0, TasksMax=128,
              CPUQuota="200%", CPUQuotaPeriodSec="100ms")
BOOT, INVOCATION = "1"*32, "2"*32
PARENT = cg.GroupObservation((1,10,3), True, False, (), 2147483648, 0, 128, (200000,100000))
SERVICE = replace(PARENT, identity=(1,11,3), pids=(42,))
STOP, HOLD, EMPTY = "REQUEST_MANAGER_STOP", "QUARANTINE_REQUIRED", "EMPTY_EVIDENCE_ONLY"


def fixture():
    sources = {"src/sofia/__init__.py": b"# inert"}
    sources.update({"deployment/gentoo/"+s:b"# inert" for s in SCRIPTS})
    contract = vm.contract(b"inert", b"none", overlay(sources), "0"*64,
                           host_seconds=180, guest_seconds=60)
    return cg.WatchBinding(contract, BOOT, INVOCATION, PARENT.identity, NS)


def policy(binding):
    if (type(binding) is not cg.WatchBinding or vm.LIVE_VM_ENABLED is not False or
            vm_manager.LIVE_MANAGER_ENABLED is not False):
        raise ProtocolError("Offline binding required")
    plan = cg.manager_plan(binding.contract)
    expected = dict(LIMITS, slice_limits=LIMITS, RuntimeMaxSec=180, TimeoutStartSec=10,
                    TimeoutStopSec=5, KillMode="control-group", SendSIGKILL=True,
                    FinalKillSignal="SIGKILL", Restart="no", Delegate=False, OOMPolicy="kill",
                    NoNewPrivileges=True, ProtectControlGroups=True, PrivateNetwork=True,
                    User="sofia-vm", Group="sofia-vm", Type="exec",
                    execution_enabled=False, live_enabled=False)
    if (set(plan) != set(expected) | {"unit","contract","Slice"} or
            canonical({k:plan[k] for k in expected}) != canonical(expected) or
            binding.contract.ticket.data["seconds"] != 60 or
            not PARENT.limits_ok() or not SERVICE.limits_ok()):
        raise ProtocolError("D5 resource profile mismatch")
    return expected


@dataclass(frozen=True)
class Sample:
    elapsed_ns: int
    parent: cg.GroupObservation = PARENT
    service: cg.GroupObservation = SERVICE
    boot: str = BOOT
    invocation: str = INVOCATION
    state: str = "active"
    alive: bool = True
    stopped: bool = False


def replay(binding, samples):
    """Fixed fixture IDs only. A stop request never transitions back to monitoring."""
    limits = policy(binding)
    if (binding.group != PARENT.identity or binding.boot_id != BOOT or
            binding.invocation_id != INVOCATION or binding.started_ns != NS or
            type(samples) is not list or not 1 <= len(samples) <= 256):
        raise ProtocolError("Expected bounded fixture trace")
    last = -1
    stop_at = None
    actions = []
    for row in samples:
        if type(row) is not Sample or (actions and actions[-1] in (HOLD, EMPTY)):
            raise ProtocolError("Unexpected observation")
        t = integer(row.elapsed_ns, 0, 2**63-1-NS)
        p, s = row.parent, row.service
        if (t <= last or type(p) is not cg.GroupObservation or type(s) is not cg.GroupObservation or
                s.identity != SERVICE.identity or p.identity != binding.group or
                row.boot != binding.boot_id or row.invocation != binding.invocation_id or
                (s.populated and not p.populated) or p.pids):
            actions.append(HOLD)
            continue
        last = t
        action = cg.watchdog(binding, p, boot_id=row.boot, invocation_id=row.invocation,
                             now_ns=NS+t, state=row.state, controller_alive=row.alive,
                             manager_stop_confirmed=row.stopped)["action"]
        if action == EMPTY and (s.populated or s.frozen or not s.limits_ok()):
            action = HOLD
        if action == "MONITOR" and (not s.limits_ok() or s.frozen or 42 not in s.pids or
                (row.state == "activating" and t >= limits["TimeoutStartSec"]*NS) or stop_at is not None):
            action = STOP
        if action == STOP and stop_at is None:
            stop_at = t
        if stop_at is not None and t >= stop_at+limits["TimeoutStopSec"]*NS:
            action = HOLD
        actions.append(action)
    return actions


def model_report():
    b = fixture()
    empty = Sample(2*NS, parent=replace(PARENT,populated=False),
                   service=replace(SERVICE,pids=(),populated=False),state="inactive",stopped=True)
    cases = {
        "ordinary": ([Sample(0),empty], ["MONITOR",EMPTY]),
        "controller_loss": ([Sample(0,alive=False),Sample(NS),empty], [STOP,STOP,EMPTY]),
        "timeout": ([Sample(180*NS),Sample(185*NS)], [STOP,HOLD]),
        "changed_service": ([Sample(0,service=replace(SERVICE,identity=(1,12,3)))],[HOLD]),
        "swap_drift": ([Sample(0,service=replace(SERVICE,swap=1))],[STOP]),
        "descendants": ([replace(empty,parent=PARENT)],[STOP]),
    }
    outcomes = {}
    for key, (samples, expected) in cases.items():
        outcomes[key] = replay(b, samples)
        if outcomes[key] != expected:
            raise ProtocolError("Unexpected watchdog decision")
    return dict(synthetic_only=True, manager_plan=policy(b), guest_budget_s=60,
                traces=outcomes, manager_contacted=False, cgroup_modified=False,
                limit_enforcement_verified=False, vm_destruction_verified=False,
                independent_manager_tested=False)
