"""Synthetic VM harness contract; privileged Linux syscalls are never called."""
import importlib.util
import os
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import pytest
from sofia.infrastructure.linux.filesystem import IsolationError

path=Path(__file__).resolve().parents[2]/'deployment/gentoo/vm_mount_probe.py'
spec=importlib.util.spec_from_file_location('sofia_test_vm_mount_probe',path)
vm=importlib.util.module_from_spec(spec);sys.modules[spec.name]=vm;spec.loader.exec_module(vm)


@pytest.mark.parametrize('argv,env',[([],None),([], '1'),([vm.OPT_IN],None),([vm.OPT_IN],'yes'),([vm.OPT_IN,'extra'],'1')])
def test_live_opt_in_refused(monkeypatch,argv,env):
    if env is None:monkeypatch.delenv('SOFIA_MOUNT_VM',raising=False)
    else:monkeypatch.setenv('SOFIA_MOUNT_VM',env)
    monkeypatch.setattr(vm,'_synthetic_probe',lambda:pytest.fail('must not provision'))
    assert vm.main(argv)==2


def test_nonroot_never_allowed(monkeypatch):
    monkeypatch.setenv('SOFIA_MOUNT_VM','1')
    monkeypatch.setattr(vm,'os',SimpleNamespace(environ=os.environ,getuid=lambda:1000,geteuid=lambda:1000))
    with pytest.raises(IsolationError):vm._gate([vm.OPT_IN])


def test_loop_config_payload():
    raw=vm._config_payload(123)
    assert len(raw)==304 and struct.unpack_from('=II',raw)==(123,512)
    record=vm.inspect.decode_loop_status(raw[8:240]);assert record.flags==5 and record.offset==0 and record.size_limit==0
    assert raw[240:]==bytes(64)


@pytest.mark.parametrize('failure',[None,'root','unmount','close_loop','detach'])
def test_cleanup_reverse_order_and_partial_failures(monkeypatch,failure):
    events=[]
    def unmount(target):
        events.append(('unmount',target))
        if failure=='unmount' and target=='b':raise OSError('simulated')
    def close(fd):
        events.append(('close',fd))
        if (failure=='root' and fd==12) or (failure=='close_loop' and fd==2):raise OSError('simulated')
    def detach(handle):
        events.append(('detach',handle.fd))
        if failure=='detach' and handle.fd==2:raise IsolationError('simulated')
    monkeypatch.setattr(vm,'os',SimpleNamespace(close=close));monkeypatch.setattr(vm,'_check_detached',detach)
    r=vm.Resources(SimpleNamespace(unmount=unmount))
    r.loops.extend([vm.LoopHandle(1,'/dev/loop1',(7,1)),vm.LoopHandle(2,'/dev/loop2',(7,2))]);r.mounts.extend(['a','b']);r.roots.extend([11,12])
    if failure is None:r.cleanup()
    else:
        with pytest.raises(IsolationError,match='discard VM'):r.cleanup()
    assert events==[('close',12),('close',11),('unmount','b'),('unmount','a'),('close',2),('close',1),('detach',2),('detach',1)]
    with pytest.raises(IsolationError):r.cleanup()


def test_partial_acquisition_cleanup(monkeypatch):
    events=[];r=vm.Resources(SimpleNamespace(unmount=lambda t:events.append(('unmount',t))))
    monkeypatch.setattr(vm,'os',SimpleNamespace(close=lambda n:events.append(('close',n))))
    monkeypatch.setattr(vm,'_check_detached',lambda h:events.append(('detach',h.fd)))
    r.loops.append(vm.LoopHandle(1,'/dev/loop1',(7,1)))  # next mount failed
    r.cleanup()
    assert events==[('close',1),('detach',1)]


def test_namespace_must_change_before_any_mount(monkeypatch):
    events=[]
    monkeypatch.setattr(vm,'_check_staging',lambda:None)
    monkeypatch.setattr(vm,'Kernel',lambda:SimpleNamespace(new_namespace=lambda:events.append('unshare'),private=lambda:pytest.fail('must not mount in origin')))
    # No actual unshare performed: the real namespace FD identities are equal.
    with pytest.raises(IsolationError,match='separation'):vm._synthetic_probe()
    assert events==['unshare']
