"""WORM checkpoint-anchor store over the versioned object store (SPEC 3.4.5).

Implements the :class:`~backend.app.assurance.ledger.AnchorStore` protocol on the
``petrovault-ledger-anchors`` bucket (Object Lock COMPLIANCE in production). The
signing key id travels as object metadata.
"""

from __future__ import annotations

import hashlib
from typing import Final

from backend.app.assurance.ledger import StoredAnchor
from backend.app.storage.keys import ANCHORS_BUCKET
from backend.app.storage.object_store import ObjectNotFound, ObjectStore

SIGNING_KEY_METADATA: Final = "signing-key-id"


class ObjectStoreAnchorStore:
    def __init__(self, store: ObjectStore, bucket: str = ANCHORS_BUCKET) -> None:
        self._store = store
        self._bucket = bucket

    def put(self, key: str, body: bytes, *, signing_key_id: str) -> str:
        digest = hashlib.sha256(body).hexdigest()
        return self._store.put(self._bucket, key, body,
                               {SIGNING_KEY_METADATA: signing_key_id, "sha256": digest},
                               sha256=digest)

    def get(self, key: str, version_id: str) -> bytes | None:
        try:
            return self._store.get(self._bucket, key, version_id).body
        except ObjectNotFound:
            return None

    def latest(self, prefix: str) -> StoredAnchor | None:
        found = self._store.latest(self._bucket, prefix)
        if found is None:
            return None
        return StoredAnchor(found.key, found.version_id, found.body,
                            found.metadata.get(SIGNING_KEY_METADATA, ""))
