import json
from pathlib import Path
import pytest
import importlib.util
from sofia.integration.protocol import ProtocolError

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("evidence",ROOT/"deployment/gentoo/r6/evidence.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
NAMES = json.loads((ROOT/'docs/validation/v0.11.8-r4/rc1.json').read_bytes())['modules']
STATUS = 'R6 STATUS exit=0 signal=0 user_us=10 sys_us=2 cpu_us=12 rss_kib=22'


def sample():
    lines = [f'R5 CPU {i} {r.CPU}' for i in range(2)] + ['R6 RNG WAIT', STATUS, 'R6 RNG READY']
    order = NAMES.copy()
    order[0], order[4] = order[4], order[0]
    order[45], order[3] = order[3], order[45]
    for i, term in enumerate(r.TERMS):
        lines += [f'R6 EXEC probe={i} cpu_limit_s=8 wall_limit_ms=10000', 'R6 STEP 123 script']
        if not i:
            lines += ['R6 SQL OK']
        lines += [f'R6 OK {i} {name}' for name in order[i::5]]
        lines += ['R6 TERM '+term, STATUS, f'R5 PROBE {i} 0']
    return ('\n'.join(lines+['R5 DIAGNOSTIC END 0'])+'\n').encode()


@pytest.mark.parametrize('wait,crlf', [(True,True),(False,False)])
def test_good(wait, crlf):
    data = sample()
    if not wait:
        data = data.replace(b'R6 RNG WAIT\n', b'')
    if crlf:
        data = data.replace(b'\n', b'\r\n')
    report = r.transcript(data, NAMES)
    assert report['imports'] == 62 and len(report['metrics']) == 5
    assert not any(report[k] for k in ('execution_enabled','production_enabled','independent_review'))


@pytest.mark.parametrize('old,new', [
    (b'CPU 1',b'CPU 0'), (b'178bfbfd',b'078bfbfd'), (b'RNG READY',b'RNG FAILED'),
    (b'R6 SQL OK',b''), (b'R6 SQL OK',b'R6 SQL OK\nR6 SQL OK'),
    (b'R6 OK 0 _codecs_cn',b'R6 OK 0 _sqlite3'), (b'R6 OK 4 _asyncio',b''),
    (b'TERM vt100',b'TERM linux'), (b'cpu_us=12',b'cpu_us=13'),
    (b'signal=0',b'signal=9'), (b'exit=0',b'exit=1'), (b'cpu_limit_s=8',b'cpu_limit_s=9'),
    (b'R5 PROBE 0 0',b'R5 PROBE 0 1'), (b'END 0',b'END 3'),
    (b'END 0',b'END 0\nR5 DIAGNOSTIC END 0'), (b'END 0',b'END 0\nKernel panic'),
    (b'R6 SQL OK',b'xxxR6 SQL OK'), (b'rss_kib=22',b'rss_kib=600000')])
def test_bad_event(old,new):
    assert old in sample()
    with pytest.raises(ProtocolError):
        r.transcript(sample().replace(old,new,1),NAMES)


@pytest.mark.parametrize('raw',[b'',sample()[:-1],b'a'*262144+sample()])
def test_size(raw):
    with pytest.raises(ProtocolError):
        r.transcript(raw,NAMES)


@pytest.mark.parametrize('names',[NAMES[:-1],NAMES[::-1],NAMES[:61]+[NAMES[0]]])
def test_inventory(names):
    with pytest.raises(ProtocolError):
        r.groups(names)


def test_batches():
    parts = r.groups(NAMES)
    assert list(map(len,parts)) == [13,13,12,12,12]
    assert sorted(sum(parts,[])) == NAMES


def example():
    plan = dict(initrd=r.IMAGE, kernel=r.KERNEL, network=False, host_shares=False,
                host_memory_bytes=2147483648, rng_gate_seconds=45)
    service = dict(observed=dict(diagnostic=True, returncode=0, serial=r.SERIAL),
                   parent_empty=True, slice_removed=True, pidfd_exit=True,
                   claim='claim', binding=r.BINDING, services={'vm': 'instance'})
    result = dict(trial_passed=True, qemu_invoked=True, vm_started=True, independent_review=False,
                  production_enabled=False, vm_destruction_verified=False,
                  host_services=service, prepared_plan=plan)
    return result, dict(claim='claim', services=service['services'].copy()), dict(plan=plan.copy())


def test_linkage():
    r.compare(*example(),'claim')


@pytest.mark.parametrize('path,value', [
    ('production_enabled', True), ('vm_destruction_verified',True),
    ('independent_review',True), ('trial_passed',False), ('host_services.claim','other'),
    ('host_services.binding','other'), ('host_services.pidfd_exit',False),
    ('host_services.parent_empty',False), ('host_services.slice_removed',False),
    ('host_services.observed.returncode',False), ('prepared_plan.network',True)])
def test_bad_linkage(path,value):
    args = example()
    obj = args[0]
    *keys, field = path.split('.')
    for key in keys:
        obj = obj[key]
    obj[field] = value
    with pytest.raises(ProtocolError):
        r.compare(*args,'claim')
