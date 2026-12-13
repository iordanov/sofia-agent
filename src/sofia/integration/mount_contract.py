"""Bind offline archive candidates to the existing physical review digest."""
from sofia.domain import Digest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.mount_sources import MountSourceBundle
from .materialization import PhysicalReview
from .protocol import decode, ProtocolError


def mount_preparation_record(review,bundle):
    if type(review) is not PhysicalReview or type(bundle) is not MountSourceBundle:
        raise ProtocolError('Verified review and archive handles required')
    data=decode(review.raw)
    snapshot=bundle.snapshot.descriptor(); rootfs=bundle.rootfs.descriptor()
    if (canonical(data)!=review.raw or data.get('execution_enabled') is not False or
            data.get('mount_sources_verified_live') is not False or
            data.get('snapshot_manifest')!=snapshot['tree_manifest'] or
            data.get('rootfs_manifest')!=rootfs['tree_manifest']):
        raise ProtocolError('Archive tree review mismatch')
    obj={'version':1,'job':Digest(data['job']).value,'physical_review':review.digest.value,
         'snapshot_archive':snapshot,'rootfs_archive':rootfs,'mountable':False,
         'execution_enabled':False,'live_image_attested':False}
    return canonical(obj)
