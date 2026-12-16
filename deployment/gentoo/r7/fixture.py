"""Synthetic fixture only. No privileges or real authorization."""
from uuid import UUID
from sofia.domain import Action, ActionId, ActionKind, Digest, ProjectId, ProfilePayload, TaskId
from sofia.application.security.rules import ProfileRule
from sofia.integration.job_contract import JobBinding, toolchain_manifest
from worker import ARGV, SNAPSHOT, SANDBOX, BOUNDS


def fixture(now, rootfs, executable):
    ids = [str(UUID(int=n)) for n in range(1,8)]
    profile = ProfileRule.command(ActionKind.BUILD,'r7-check',ARGV)
    act = Action(ActionId(UUID(ids[0])),TaskId(UUID(ids[1])),ProjectId(UUID(ids[2])),
                 ActionKind.BUILD,ProfilePayload(profile.profile,profile.digest))
    proof = Digest.canonical({'actor':ids[3],'project':ids[2],'action':act.digest.value,
                              'policy':1,'approval':ids[4],'limits':list(BOUNDS)})
    return JobBinding.from_wire(dict(version=1,epoch=ids[5],fence=1,actor=ids[3],project=ids[2],
        task=ids[1],action=ids[0],kind='build',profile=profile.profile,profile_digest=profile.digest.value,
        dependencies=[],action_digest=act.digest.value,policy=1,approval=ids[4],
        approval_record=Digest.of(b'R7 synthetic, no live authorization').value,
        expires=now+300,authorization=proof.value,snapshot=Digest.of(SNAPSHOT).value,
        revision=0,toolchain=Digest.of(toolchain_manifest(ARGV,rootfs,executable)).value,
        sandbox=Digest.of(SANDBOX).value,argv=list(ARGV),limits=list(BOUNDS)))
