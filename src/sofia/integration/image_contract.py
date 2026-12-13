"""Offline physical image approval extension. No mount, loop device or job start."""
from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
from sofia.domain import Digest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.romfs_image import SealedImage, build_romfs, MAX_IMAGE
from sofia.infrastructure.linux.sealed_tree import MAX_ENTRIES, MAX_TOTAL
from .materialization import PhysicalReview, prepare_review
from .protocol import decode, fields, integer, ProtocolError

_ROLES = ('snapshot','rootfs','launcher')


@dataclass(frozen=True, slots=True)
class ImageBundle:
    snapshot: SealedImage
    rootfs: SealedImage
    launcher: SealedImage

    def close(self):
        for name in _ROLES:
            getattr(self,name).close()

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()


def build_images(snapshot, rootfs, launchers):
    with ExitStack() as stack:
        result=ImageBundle(*(stack.enter_context(build_romfs(t)) for t in (snapshot,rootfs,launchers)))
        stack.pop_all()
        return result


def validate_image_review(data, required):
    """Strict persisted shape check. Byte checks occur at staging and pinning."""
    if type(data) is not dict or type(required) is not bool:
        raise ProtocolError('Invalid image review')
    if not required:
        if 'image_attestation' in data:
            raise ProtocolError('Image mode not registered')
        return
    att=data.get('image_attestation')
    fields(att,('version','images','mount_verified_live','host_runtime_attested','execution_enabled'))
    if (type(att['version']) is not int or att['version']!=1 or any(att[k] is not False for k in
            ('mount_verified_live','host_runtime_attested','execution_enabled'))):
        raise ProtocolError('Offline image review required')
    fields(att['images'],_ROLES)
    for role in _ROLES:
        item=att['images'][role]
        fields(item,('format','sha256','bytes','tree_manifest','entries','payload_bytes','sealed',
                     'mount_verified_live','execution_enabled'))
        size=integer(item['bytes'],1024,MAX_IMAGE)
        integer(item['entries'],0,MAX_ENTRIES)
        payload=integer(item['payload_bytes'],0,MAX_TOTAL)
        if (item['format']!='sofia-romfs-v1' or size%1024 or payload>=size or item['sealed'] is not True or
                item['execution_enabled'] is not False or item['mount_verified_live'] is not False or
                item['tree_manifest']!=data.get(role+'_manifest')):
            raise ProtocolError('Image manifest binding mismatch')
        if any(type(item[k]) is not str or not re.fullmatch('[0-9a-f]{64}',item[k]) for k in ('sha256','tree_manifest')):
            raise ProtocolError('Invalid image digest')


def prepare_image_review(images, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config):
    if type(images) is not ImageBundle or any(type(getattr(images,k)) is not SealedImage for k in _ROLES):
        raise ProtocolError('Verified image handles required')
    base=prepare_review(job,snapshot_bytes,snapshot,rootfs,launchers,toolchain,sandbox,config)
    data=decode(base.raw)
    data['image_attestation']={'version':1,'images':{k:getattr(images,k).verify(t) for k,t in
        zip(_ROLES,(snapshot,rootfs,launchers))},'mount_verified_live':False,
        'host_runtime_attested':False,'execution_enabled':False}
    validate_image_review(data,True)
    return PhysicalReview(canonical(data))


class PinnedImages:
    """Owned read-only FDs of exact approved bytes, NOT a live lease or mount grant."""
    def __init__(self, descriptors, stack):
        self._fds=tuple(descriptors); self._stack=stack

    @property
    def fds(self):
        if self._stack is None:
            raise ProtocolError('Pinned images closed')
        return self._fds

    def close(self):
        if self._stack is not None:
            stack,self._stack=self._stack,None
            stack.close()

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()


def pin_images(review, images, snapshot, rootfs, launchers):
    """Internal byte pinning, caller must first check a current independent approval."""
    if type(review) is not PhysicalReview or type(images) is not ImageBundle:
        raise ProtocolError('Image review required')
    data=decode(review.raw)
    if canonical(data)!=review.raw:
        raise ProtocolError('Noncanonical image review')
    validate_image_review(data,True)
    with ExitStack() as stack:
        descriptors=[]
        for role,tree in zip(_ROLES,(snapshot,rootfs,launchers)):
            image=getattr(images,role); expected=data['image_attestation']['images'][role]
            if type(image) is not SealedImage or image.verify(tree)!=expected:
                raise ProtocolError('Approved image bytes changed')
            fd=image.duplicate_verified(tree,expected['sha256'])
            stack.callback(os.close,fd); descriptors.append(fd)
        return PinnedImages(descriptors,stack.pop_all())
