import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from sofia.infrastructure.linux import sandbox as sb


class ExitTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p=Path(tmp.name)
        for k in ('cgroup.procs','cgroup.threads'):
            (self.p/k).write_text('')
        self.events=self.p/'cgroup.events'
        self.events.write_text('populated 1\n')

    def test_accounting_lag(self):
        with patch.object(sb.time,'sleep',side_effect=lambda n:self.events.write_text('populated 0\n')):
            self.assertTrue(sb._natural_exit(self.p))

    def test_still_populated(self):
        with patch.object(sb.time,'monotonic',side_effect=[1,1.3]):
            self.assertFalse(sb._natural_exit(self.p))

    def test_remaining_tasks(self):
        for k in ('cgroup.procs','cgroup.threads'):
            (self.p/k).write_text('123\n')
            self.assertFalse(sb._natural_exit(self.p))
            (self.p/k).write_text('')

    def test_nested_group(self):
        (self.p/'child').mkdir()
        self.assertFalse(sb._natural_exit(self.p))

    def test_bad_state(self):
        for state in ('','populated 1\npopulated 0','populated 2'):
            self.events.write_text(state)
            self.assertFalse(sb._natural_exit(self.p))

    def test_already_empty(self):
        self.events.write_text('populated 0\nfrozen 0\n')
        self.assertTrue(sb._natural_exit(self.p))
