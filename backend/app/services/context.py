"""The verified caller of a request (T-14 replaces how it is produced, not its shape)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Principal:
    """Authenticated caller bound to exactly one partition.

    ``tenant_id`` is the verified partition (JWT ``tenant_id`` matched against
    ``X-Data-Partition-ID``), ``actor_id`` the JWT ``sub``. ``roles`` /
    ``permissions`` drive the SPEC 3.2.3 default-deny matrix.
    """

    tenant_id: str
    actor_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)

    def has_role(self, *roles: str) -> bool:
        return bool(self.roles.intersection(roles))
