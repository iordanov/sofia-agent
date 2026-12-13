"""Offline-only handoff boundary. Does not grant mounts or expose received FDs.

A trusted worker pins current approved images; a separately authenticated
receiver checks the exact locally supplied plan and trees. The receiver owns
its copies until a release, disconnect, invalid packet or monotonic deadline.
"""
import os
import secrets
import time
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux.fd_transport import (
    authenticate, send_packet, receive_packet, close_fds, remaining)
from sofia.infrastructure.linux.mount_inspection import verify_image_fd
from .protocol import decode, ProtocolError
from .mount_provisioner import MountPlan, prepare_mount_plan
from .image_contract import prepare_image_review


MAX_SECONDS = 120


def deadline(seconds):
    if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
        raise ProtocolError('Invalid handoff timeout')
    return time.monotonic() + seconds


def packet(kind, plan, challenge):
    if type(plan) is not MountPlan:
        raise ProtocolError('Exact offline plan required')
    from .protocol import nonce
    nonce(challenge)
    return canonical({'version':1,'kind':kind,'plan':plan.digest.value,
                      'challenge':challenge,'execution_enabled':False})


def _expect(raw, kind, plan, challenge=None):
    data = decode(raw)
    token = data.get('challenge') if challenge is None else challenge
    if raw != packet(kind, plan, token):
        raise ProtocolError('Handoff packet binding mismatch')
    return token


def _read(sock, cred, end, kind, plan, challenge=None):
    raw, _ = receive_packet(sock, cred, 0, end)
    return _expect(raw, kind, plan, challenge)


def _verify(plan, fds, trees, end):
    if type(trees) is not tuple or len(trees) != 3:
        raise ProtocolError('Three trusted trees required')
    identities = set()
    for spec, fd, tree in zip(plan.specifications, fds, trees):
        remaining(end)
        if tree.digest != spec[3]:
            raise ProtocolError('Tree binding mismatch')
        verify_image_fd(fd, tree, spec[1], spec[2])
        st = os.fstat(fd)
        identities.add((st.st_dev, st.st_ino))
    if len(identities) != 3:
        raise ProtocolError('Repeated image object')
    remaining(end)


def receive_offline(sock, worker_uid, plan, trees, journal, *, seconds=30, challenge=None):
    """Own socket and copies for one session. Never call mount or return FDs."""
    from .handoff_journal import HandoffJournal
    if type(journal) is not HandoffJournal or type(plan) is not MountPlan:
        raise ProtocolError('Exact receiver configuration required')
    end = deadline(seconds)
    # An external trusted supervisor may generate and pass a fresh challenge
    # before spawning this one-shot receiver. Never accept it from the peer.
    if challenge is None:
        challenge = secrets.token_hex(16)
    fds = ()
    verified = False
    reason = 'REJECTED'
    with sock, journal.session(plan.digest.value, challenge, worker_uid) as record:
        try:
            cred = authenticate(sock, worker_uid)
            send_packet(sock, packet('challenge', plan, challenge), (), end)
            raw, fds = receive_packet(sock, cred, 3, end)
            _expect(raw, 'offer', plan, challenge)
            _verify(plan, fds, trees, end)
            record('VERIFIED')
            verified = True
            send_packet(sock, packet('accepted', plan, challenge), (), end)
            _read(sock, cred, end, 'release', plan, challenge)
            reason = 'RELEASED'
        except EOFError:
            reason = 'DISCONNECTED'
        except TimeoutError:
            reason = 'TIMEOUT'
        finally:
            close_fds(fds)
        record(reason)
        if reason == 'RELEASED':
            send_packet(sock, packet('closed', plan, challenge), (), end)
    return {'version':1,'plan':plan.digest.value,'verified':verified,'status':reason,
            'receiver_fds_closed':True,'mount_performed':False,'execution_enabled':False}


def offer_approved(sock, provisioner_uid, service, images, job, snapshot_bytes, snapshot,
                   rootfs, launchers, toolchain, sandbox, config, *, seconds=30):
    """Worker-local call only. Revalidate current approval before and after ACK.

    No retry on lost ACK. Closing the channel makes the receiver release its
    owned copies; it cannot start an execution or perform a mount.
    """
    from .fence_sync import WorkerFenceService
    with sock:
        if (type(service) is not WorkerFenceService or os.geteuid() != service.ledger.worker_uid or
                provisioner_uid == service.ledger.agent_uid or service.is_human(provisioner_uid)):
            raise ProtocolError('Trusted worker service required')
        end = deadline(seconds)
        args = (images, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config)
        plan = prepare_mount_plan(prepare_image_review(*args))
        cred = authenticate(sock, provisioner_uid)
        challenge = _read(sock, cred, end, 'challenge', plan)
        with service.pin_approved_images(*args) as pins:
            send_packet(sock, packet('offer', plan, challenge), pins.fds, end)
            _read(sock, cred, end, 'accepted', plan, challenge)
            with service.pin_approved_images(*args):
                send_packet(sock, packet('release', plan, challenge), (), end)
                _read(sock, cred, end, 'closed', plan, challenge)
        return {'version':1,'plan':plan.digest.value,'status':'OFFLINE_HANDOFF_CLOSED',
                'mount_performed':False,'execution_enabled':False}
