"""Physical-well identity resolution across every normalized header identifier.

docs/SPEC.md Section 5.1.2 step 1 requires every UWI/API/name alias of one physical well
to form a single group. ``physical_well_key`` alone is a *precedence-selected* key (UWI >
API > WELLID > WELL_NAME > WELL), so a file carrying ``UWI=X, WELL=NAME`` and a file
carrying only ``WELL=NAME`` get different keys although they share a physical identifier.
This module unions wells sharing **any** normalized identifier token (union-find over
:attr:`LoadedWell.identity_tokens`) and derives deterministic, order-invariant group keys.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from backend.app.petrophysics.loader import LoadedWell


@dataclass(frozen=True)
class IdentityResolution:
    """Alias-aware grouping of the development wells and the reserved holdout.

    Attributes:
        development_groups: sorted group keys of development wells that do **not** alias
            the holdout (the effective LOGO groups).
        group_of: development well index -> group key, for non-aliased wells only.
        aliased_development: indices of development wells that share any identifier
            (directly or transitively) with the reserved holdout.
        holdout_keys: the holdout's ``physical_well_key`` plus those of every aliased
            development well - none of them may appear in any CV fold.
        key_to_group: ``physical_well_key`` -> group key for non-aliased development
            wells, used to canonicalize the keys of supplied CV folds.
    """

    development_groups: list[str]
    group_of: dict[int, str]
    aliased_development: frozenset[int]
    holdout_keys: frozenset[str]
    key_to_group: dict[str, str]

    @property
    def holdout_aliased(self) -> bool:
        return bool(self.aliased_development)

    def reference_wells(self, development_wells: Sequence[LoadedWell]) -> list[LoadedWell]:
        """Non-aliased development wells in a canonical, input-order-invariant order."""
        indexed = [(i, w) for i, w in enumerate(development_wells) if i in self.group_of]
        indexed.sort(key=lambda iw: (
            self.group_of[iw[0]], iw[1].physical_well_key, iw[1].well_id, iw[1].curve_version
        ))
        return [w for _, w in indexed]


class _UnionFind:
    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, i: int) -> int:
        while self._parent[i] != i:
            self._parent[i] = self._parent[self._parent[i]]
            i = self._parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[max(ra, rb)] = min(ra, rb)


def resolve_identities(
    development_wells: Sequence[LoadedWell], holdout_well: LoadedWell | None
) -> IdentityResolution:
    """Union wells sharing any normalized identifier and reserve the holdout's component.

    The holdout (if any) is node ``len(development_wells)``. Every development well in
    the holdout's connected component is *aliased*: excluded from the development groups,
    the drift reference and any CV fold. Each remaining component's group key is the
    lexicographically smallest ``physical_well_key`` in it, so the grouping does not
    depend on input order.
    """
    wells = [*development_wells, *([holdout_well] if holdout_well is not None else [])]
    uf = _UnionFind(len(wells))
    owner: dict[str, int] = {}
    for index, well in enumerate(wells):
        for token in sorted(well.identity_tokens):
            if token in owner:
                uf.union(owner[token], index)
            else:
                owner[token] = index

    n_dev = len(development_wells)
    holdout_root = uf.find(n_dev) if holdout_well is not None else None
    components: dict[int, list[int]] = {}
    aliased: set[int] = set()
    for index in range(n_dev):
        root = uf.find(index)
        if root == holdout_root:
            aliased.add(index)
        else:
            components.setdefault(root, []).append(index)

    group_of: dict[int, str] = {}
    key_to_group: dict[str, str] = {}
    for members in components.values():
        group = min(development_wells[i].physical_well_key for i in members)
        for i in members:
            group_of[i] = group
            key_to_group[development_wells[i].physical_well_key] = group

    holdout_keys: set[str] = set()
    if holdout_well is not None:
        holdout_keys.add(holdout_well.physical_well_key)
        holdout_keys.update(development_wells[i].physical_well_key for i in aliased)
    return IdentityResolution(
        development_groups=sorted(set(group_of.values())),
        group_of=group_of,
        aliased_development=frozenset(aliased),
        holdout_keys=frozenset(holdout_keys),
        key_to_group=key_to_group,
    )
