"""Model observations only. Never invoke a manager."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from sofia.integration import vm_limits_r4 as m
from sofia.integration.protocol import ProtocolError

S, N = m.Sample, m.NS


class BudgetTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binding = m.fixture()

    def run_trace(self, *rows):
        return m.replay(self.binding, list(rows))

    def test_deadline(self):
        self.assertEqual(self.run_trace(S(180*N-1), S(180*N)), ["MONITOR",m.STOP])

    def test_startup(self):
        self.assertEqual(self.run_trace(S(10*N-1,state="activating"),S(10*N,state="activating")),
                         ["MONITOR",m.STOP])

    def test_stop_not_extended(self):
        self.assertEqual(self.run_trace(S(0,alive=False),S(5*N-1),S(5*N)),[m.STOP,m.STOP,m.HOLD])

    def test_failed(self):
        self.assertEqual(self.run_trace(S(0,state="failed")),[m.STOP])

    def test_frozen(self):
        for slot in ("parent","service"):
            group = getattr(S(0),slot)
            self.assertEqual(self.run_trace(replace(S(0),**{slot:replace(group,frozen=True)})),[m.STOP])

    def test_limit_drift(self):
        for slot in ("parent","service"):
            for k,v in (("cpu",(200001,100000)),("cpu",(200000,99999)),("memory",None),
                        ("swap",1),("tasks",129)):
                group = replace(getattr(S(0),slot),**{k:v})
                self.assertEqual(self.run_trace(replace(S(0),**{slot:group})),[m.STOP])

    def test_lost_main(self):
        self.assertEqual(self.run_trace(S(0,service=replace(m.SERVICE,pids=(43,)))),[m.STOP])

    def test_direct_parent_members(self):
        self.assertEqual(self.run_trace(S(0,parent=replace(m.PARENT,pids=(41,)))),[m.HOLD])

    def test_recreated(self):
        for slot in ("parent","service"):
            group=replace(getattr(S(0),slot),identity=(1,99,3))
            self.assertEqual(self.run_trace(replace(S(0),**{slot:group})),[m.HOLD])

    def test_other_boot(self):
        self.assertEqual(self.run_trace(S(0,boot="3"*32)),[m.HOLD])

    def test_other_invocation(self):
        self.assertEqual(self.run_trace(S(0,invocation="4"*32)),[m.HOLD])

    def test_time_reversal(self):
        self.assertEqual(self.run_trace(S(2),S(1)),["MONITOR",m.HOLD])

    def test_time_repeat(self):
        self.assertEqual(self.run_trace(S(1),S(1)),["MONITOR",m.HOLD])

    def test_bad_trace(self):
        for trace in ([],[S(0)]*257,[S(True)],[S(-1)],[None],[S(0,alive=1)]):
            self.assertRaises(ProtocolError,m.replay,self.binding,trace)

    def test_terminal(self):
        self.assertRaises(ProtocolError,self.run_trace,S(0,boot="changed"),S(1))

    def test_inconsistent_pair(self):
        self.assertEqual(self.run_trace(S(1,parent=replace(m.PARENT,populated=False))),[m.HOLD])

    def test_empty_needs_confirmation(self):
        empty=S(N,state="inactive",parent=replace(m.PARENT,populated=False),
                service=replace(m.SERVICE,populated=False,pids=()))
        self.assertEqual(self.run_trace(empty),[m.HOLD])
        self.assertEqual(self.run_trace(replace(empty,stopped=True)),[m.EMPTY])
        self.assertEqual(self.run_trace(replace(empty,stopped=True,parent=m.PARENT)),[m.STOP])
        self.assertEqual(self.run_trace(replace(empty,stopped=True,elapsed_ns=180*N)),[m.HOLD])

    def test_policy_drift(self):
        for prop,value in (("MemorySwapMax",False),("TasksMax",127),("Delegate",True),
                           ("RuntimeMaxSec",181),("ExecStart","unused"),("slice_limits",{})):
            plan=dict(m.cg.manager_plan(self.binding.contract),**{prop:value})
            with patch.object(m.cg,"manager_plan",return_value=plan):
                self.assertRaises(ProtocolError,m.policy,self.binding)

    def test_disabled(self):
        with patch.object(m.vm_manager,"LIVE_MANAGER_ENABLED",True):
            self.assertRaises(ProtocolError,m.policy,self.binding)

    def test_stable_report(self):
        r=m.model_report()
        self.assertEqual(r,m.model_report())
        self.assertEqual(len(r["traces"]),6)
        for flag in ("manager_contacted","cgroup_modified","limit_enforcement_verified",
                     "vm_destruction_verified","independent_manager_tested"):
            self.assertIs(r[flag],False)
