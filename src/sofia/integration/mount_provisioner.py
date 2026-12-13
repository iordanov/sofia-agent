"""Strict VM inspection contract, not a mount grant or privileged provisioner.

The caller is trusted local worker code. Current approval is checked before
and after read-only inspection; no authority survives a fence change. No RPC
operation, job execution, mount syscall or live worker is introduced.
"""
from dataclasses import dataclass
import re
from sofia.domain import Digest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.mount_inspection import (
    inspect_mounts, verify_namespace_cleanup, verify_loop_detached, REQUIRED_FLAGS)
from .materialization import PhysicalReview
from .image_contract import prepare_image_review, validate_image_review
from .protocol import decode, fields, integer, ProtocolError
from sofia.infrastructure.linux.romfs_image import MAX_IMAGE

ROLES = ('snapshot','rootfs','launcher')
# Deliberately different from any production paths. No caller-chosen mountpoint.
VM_ROOT = '/run/sofia-mount-probe'


@dataclass(frozen=True, slots=True)
class MountPlan:
    raw: bytes

    def __post_init__(self):
        data = decode(self.raw)
        fields(data,('version','job','review','namespace','format','mount_flags','loop_flags',
                     'logical_sector_bytes','mounts','cleanup_order','mount_performed','execution_enabled'))
        if (canonical(data)!=self.raw or type(data['version']) is not int or data['version']!=1 or
                data['namespace']!='distinct-recursively-private' or data['format']!='romfs' or
                data['mount_flags']!=sorted(REQUIRED_FLAGS) or data['loop_flags']!=['read_only','autoclear'] or
                type(data['logical_sector_bytes']) is not int or data['logical_sector_bytes']!=512 or
                data['cleanup_order']!=list(reversed(ROLES)) or data['mount_performed'] is not False or
                data['execution_enabled'] is not False or type(data['mounts']) is not list or len(data['mounts'])!=3):
            raise ProtocolError('Strict offline mount plan required')
        for value in (data['job'],data['review']):
            if type(value) is not str or not re.fullmatch('[0-9a-f]{64}',value):
                raise ProtocolError('Invalid plan digest')
        for role,item in zip(ROLES,data['mounts']):
            fields(item,('role','target','sha256','bytes','tree_manifest'))
            if item['role']!=role or item['target']!=VM_ROOT+'/'+role or integer(item['bytes'],1024,MAX_IMAGE)%1024:
                raise ProtocolError('Invalid mount plan role')
            for k in ('sha256','tree_manifest'):
                if type(item[k]) is not str or not re.fullmatch('[0-9a-f]{64}',item[k]):
                    raise ProtocolError('Invalid image plan digest')

    @property
    def digest(self):
        return Digest.of(self.raw)

    @property
    def data(self):
        return decode(self.raw)

    @property
    def specifications(self):
        return tuple((item['target'], item['sha256'], item['bytes'], item['tree_manifest'])
                     for item in self.data['mounts'])


def prepare_mount_plan(review):
    """Only a canonical offline image review is accepted. Plan is not permission."""
    if type(review) is not PhysicalReview:
        raise ProtocolError('Exact physical image review required')
    data = decode(review.raw)
    if type(data) is not dict or canonical(data) != review.raw or data.get('execution_enabled') is not False:
        raise ProtocolError('Canonical offline review required')
    validate_image_review(data, True)
    job = data.get('job')
    if type(job) is not str or not re.fullmatch('[0-9a-f]{64}',job):
        raise ProtocolError('Invalid job digest')
    mounts = []
    for role in ROLES:
        item = data['image_attestation']['images'][role]
        mounts.append({'role':role,'target':VM_ROOT+'/'+role,
                       'sha256':item['sha256'],'bytes':item['bytes'],
                       'tree_manifest':item['tree_manifest']})
    return MountPlan(canonical({'version':1,'job':job,'review':review.digest.value,
        'namespace':'distinct-recursively-private','format':'romfs',
        'mount_flags':sorted(REQUIRED_FLAGS), 'loop_flags':['read_only','autoclear'],'logical_sector_bytes':512,
        'mounts':mounts,'cleanup_order':list(reversed(ROLES)),
        'mount_performed':False,'execution_enabled':False}))


@dataclass(frozen=True, slots=True)
class InspectionReport:
    """Point-in-time observation, not an execution result or an ongoing lease."""
    plan: MountPlan
    namespace: tuple[int,int]
    receipts: tuple

    def __post_init__(self):
        if type(self.plan) is not MountPlan or type(self.namespace) is not tuple or len(self.namespace)!=2 or any(type(n) is not int or n<=0 for n in self.namespace):
            raise ProtocolError('Invalid historical namespace receipt')
        if type(self.receipts) is not tuple or len(self.receipts)!=3:
            raise ProtocolError('Exact three mount receipts required')
        from sofia.infrastructure.linux.mount_inspection import MountReceipt
        for receipt,spec in zip(self.receipts,self.plan.specifications):
            if (type(receipt) is not MountReceipt or (receipt.target,receipt.image_sha256,receipt.tree_manifest)!=(spec[0],spec[1],spec[3]) or
                    type(receipt.mount_id) is not int or receipt.mount_id<=0 or type(receipt.device) is not tuple or len(receipt.device)!=2 or
                    any(type(n) is not int or n<0 for n in receipt.device) or receipt.device[0]!=7):
                raise ProtocolError('Mount receipt differs from plan')
        if len({r.mount_id for r in self.receipts})!=3 or len({r.device for r in self.receipts})!=3:
            raise ProtocolError('Duplicate mount receipt')

    @property
    def raw(self):
        return canonical({'version':1,'plan':self.plan.digest.value,
            'namespace':list(self.namespace),'mounts':[
                {'target':r.target,'id':r.mount_id,'device':list(r.device),
                 'sha256':r.image_sha256,'manifest':r.tree_manifest} for r in self.receipts],
            'status':'OBSERVED_VM_MOUNTS_ONLY','execution_enabled':False})

    @property
    def digest(self):
        return Digest.of(self.raw)


def inspect_approved_mounts(service, images, job, snapshot_bytes, snapshot, rootfs, launchers,
                            toolchain, sandbox, config, *, origin_namespace_fd, block_fds, root_fds):
    """Revalidate exact independent approval before and after read-only VM inspection.

    The VM admin, not this function, must provision and remove mounts. Existing
    WorkerFenceService is the sole source of current approval. No injected
    privileged backend and no fallback to pathname opens. Returned evidence is
    historical; it cannot start a job or replace an execution receipt.
    """
    from .fence_sync import WorkerFenceService
    if type(service) is not WorkerFenceService:
        raise ProtocolError('Current worker ledger required')
    args = (images, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config)
    plan = prepare_mount_plan(prepare_image_review(*args))
    with service.pin_approved_images(*args) as pins:
        namespace, receipts = inspect_mounts(origin_namespace_fd,plan.specifications,
            pins.fds,block_fds,root_fds,(snapshot,rootfs,launchers))
        # Approval may have been revoked during the scan. Refuse even a historical
        # success report in that case. No ongoing live fence guarantee is implied.
        with service.pin_approved_images(*args):
            return InspectionReport(plan,namespace,receipts)


def inspect_cleanup(report, namespace_fd, block_fds):
    """Verify mount disappearance plus detached loops after external VM cleanup.

    Borrowed descriptors remain owned by caller. This is not global cleanup or
    a guarantee against reattachment by another privileged process.
    """
    from sofia.infrastructure.linux.mount_inspection import namespace_id
    if (type(report) is not InspectionReport or type(block_fds) is not tuple or
            len(block_fds) != len(report.receipts) or len(report.receipts)!=3 or
            namespace_id(namespace_fd) != report.namespace):
        raise ProtocolError('Exact cleanup inspection required')
    verify_namespace_cleanup(namespace_fd,report.receipts)
    for fd,receipt in zip(block_fds,report.receipts):
        verify_loop_detached(fd,receipt.device)
    return {'version':1,'inspection':report.digest.value,'namespace_cleanup_observed':True,
            'loop_detach_observed':True,'execution_enabled':False}
