"""SO_PEERCRED -> configured actor. Only a trusted accept loop supplies sockets."""
from sofia.domain import ActorId
from sofia.infrastructure.linux.peer import peer_credentials


class UnixPeerVerifier:
    def __init__(self, members: tuple[tuple[int, ActorId], ...]):
        if (type(members) is not tuple or any(type(uid) is not int or uid <= 0 or
                type(actor) is not ActorId for uid, actor in members) or
                len({uid for uid, _ in members}) != len(members)):
            raise ValueError('Invalid UID mapping')
        self._members = members

    def identify(self, peer):
        try:
            credentials = peer_credentials(peer)
        except (RuntimeError, OSError):
            return None
        if credentials.uid == 0:
            return None
        return next((actor for uid, actor in self._members if uid == credentials.uid), None)
