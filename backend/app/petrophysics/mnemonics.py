"""Versioned mnemonic alias registry, unit standardization and well-ID canonicalization.

Implements docs/SPEC.md Section 2.1 (alias map + resolution rules) and the reserved-name
rules of Section 2.1a.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

import numpy as np
import numpy.typing as npt

from backend.app.petrophysics.contracts import (
    DELTA_LOG_R,
    DEPTH_COLUMN,
    WELL_ID_COLUMN,
    is_leaky,
)
from backend.app.petrophysics.errors import UnsupportedUnitError

FloatArray = npt.NDArray[np.float64]

ALIAS_REGISTRY_VERSION: Final = "spec-v1"

# SPEC 2.1 table: canonical -> accepted aliases (canonical name itself is always accepted).
ALIAS_REGISTRY: Final[dict[str, tuple[str, ...]]] = {
    WELL_ID_COLUMN: ("UWI", "API", "WELLID", "WELL_NAME"),
    DEPTH_COLUMN: ("DEPT", "DEPTH", "MD", "MEASURED_DEPTH", "DEPTH_FT"),
    "GR": ("GAMMA", "GR_CORR", "CGR", "SGR"),
    "RHOB": ("RHOZ", "DEN", "DENSITY", "ZDEN"),
    "NPHI": ("NPOR", "NEUTRON", "TNPH", "NPHI_LS"),
    "DT": ("SONIC", "AC", "DTC", "DT_COMP"),
    "LOG10_RES": ("ILD", "RESD", "RT", "LLD", "RES_DEEP"),
    "CALI": ("CALIPER", "CAL", "HCAL"),
    "MEASURED_TOC": ("TOC", "TOC_MEAS", "PYRO_TOC", "LECO_TOC"),
}

CANONICAL_UNITS: Final[dict[str, str]] = {
    DEPTH_COLUMN: "m",
    "GR": "gAPI",
    "RHOB": "g/cm3",
    "NPHI": "v/v",
    "DT": "us/ft",
    "LOG10_RES": "log10(ohm.m)",
    "CALI": "in",
    "MEASURED_TOC": "wt%",
}

_LOOKUP: Final[dict[str, str]] = {
    name: canonical
    for canonical, aliases in ALIAS_REGISTRY.items()
    for name in (canonical, *aliases)
}

# Header (~Well section) mnemonics carrying a well identifier, in precedence order.
# ``WELL`` is the standard LAS 2.0/3.0 well-name mnemonic.
WELL_ID_HEADER_PRECEDENCE: Final[tuple[str, ...]] = ("UWI", "API", "WELLID", "WELL_NAME", "WELL")

_NON_ALNUM: Final = re.compile(r"[^A-Z0-9]+")
_UNIT_SUFFIX: Final = re.compile(r"[.:]")
_WELL_ID_UNSAFE: Final = re.compile(r"[^A-Za-z0-9_-]+")
_KEY_UNSAFE: Final = re.compile(r"[^A-Z0-9]+")
WELL_ID_MAX_LEN: Final = 64


def normalize_mnemonic(raw: str) -> str:
    """SPEC 2.1 rule 1: NFKC, strip, uppercase, drop LAS unit suffix, collapse to ``_``."""
    text = unicodedata.normalize("NFKC", raw).strip().upper()
    text = _UNIT_SUFFIX.split(text, maxsplit=1)[0]
    return _NON_ALNUM.sub("_", text).strip("_")


def resolve_mnemonic(raw: str) -> str | None:
    """Return the canonical mnemonic for ``raw`` or ``None`` when unmapped."""
    return _LOOKUP.get(normalize_mnemonic(raw))


def is_leaky_mnemonic(raw: str) -> bool:
    """SPEC 2.1a leakage regex over every spelling of a raw column / curve name.

    The NFKC form of the *whole* raw name is screened **before** ``normalize_mnemonic``
    strips the LAS unit suffix: ``GR：ｔｏｃ`` (full-width colon + full-width ``toc``)
    NFKC-folds to ``GR:toc``, which normalizes to ``GR`` and would otherwise pass as an
    allowlisted predictor. The same function screens LAS ingest and the assurance gate,
    so both layers reject identical spellings.
    """
    nfkc = unicodedata.normalize("NFKC", raw)
    normalized = normalize_mnemonic(raw)
    canonical = _LOOKUP.get(normalized)
    return (
        is_leaky(raw) or is_leaky(nfkc) or is_leaky(nfkc.casefold())
        or is_leaky(normalized) or (canonical is not None and is_leaky(canonical))
    )


def is_reserved_delta_log_r(normalized: str) -> bool:
    """True when a column normalizes to the reserved transformer output ``DELTA_LOG_R``."""
    return normalized == DELTA_LOG_R or normalized.replace("_", "") == "DELTALOGR"


# --------------------------------------------------------------------- units


@dataclass(frozen=True)
class UnitConversion:
    """A conversion from a source unit into the canonical unit."""

    label: str
    func: Callable[[FloatArray], FloatArray]
    assumed: bool = False  # True when the source unit was blank and a default was assumed


def _identity(x: FloatArray) -> FloatArray:
    return x


def _scale(factor: float) -> Callable[[FloatArray], FloatArray]:
    def apply(x: FloatArray) -> FloatArray:
        return x * factor

    return apply


def _log10_positive(x: FloatArray) -> FloatArray:
    """log10 of strictly positive values; non-positive (and NaN) become NaN."""
    out = np.full(x.shape, np.nan, dtype=np.float64)
    positive = np.isfinite(x) & (x > 0)
    out[positive] = np.log10(x[positive])
    return out


NO_CONVERSION: Final = UnitConversion("none", _identity)
FT_TO_M: Final = UnitConversion("ft_to_m(x0.3048)", _scale(0.3048))
PERCENT_TO_VV: Final = UnitConversion("percent_to_v/v(x0.01)", _scale(0.01))
US_PER_M_TO_US_PER_FT: Final = UnitConversion("us/m_to_us/ft(x0.3048)", _scale(0.3048))
OHMM_TO_LOG10: Final = UnitConversion("log10(ohm.m)", _log10_positive)
CM_TO_IN: Final = UnitConversion("cm_to_in(x0.3937)", _scale(0.3937))
MM_TO_IN: Final = UnitConversion("mm_to_in(x0.03937)", _scale(0.03937))
KGM3_TO_GCM3: Final = UnitConversion("kg/m3_to_g/cm3(x0.001)", _scale(0.001))

# Normalized spellings (see ``normalize_unit``): "Ω·m", "Ω·m" (U+2126), "ohm·m" all map
# onto these after NFKC + uppercase + middle-dot -> ".".
_OHM_UNITS: Final = frozenset(
    {"OHMM", "OHM.M", "OHM-M", "OHM_M", "OHM*M", "OHM", "OHMS", "Ω", "ΩM", "Ω.M", "Ω-M", "Ω*M"}
)

# canonical -> normalized source unit -> conversion
_UNIT_TABLE: Final[dict[str, dict[str, UnitConversion]]] = {
    DEPTH_COLUMN: {
        **dict.fromkeys(("M", "METER", "METERS", "METRE", "METRES"), NO_CONVERSION),
        **dict.fromkeys(("F", "FT", "FEET", "FOOT"), FT_TO_M),
    },
    "GR": dict.fromkeys(("GAPI", "API", "GAPI_UNITS"), NO_CONVERSION),
    "RHOB": {
        **dict.fromkeys(("G/C3", "G/CC", "G/CM3", "GM/CC", "GR/CC", "G/CM^3"), NO_CONVERSION),
        **dict.fromkeys(("KG/M3", "K/M3", "KG/M^3"), KGM3_TO_GCM3),
    },
    "NPHI": {
        **dict.fromkeys(
            ("V/V", "VV", "DEC", "FRAC", "FRACTION", "M3/M3", "CFCF", "CF/CF"), NO_CONVERSION
        ),
        **dict.fromkeys(("%", "PU", "P.U.", "PERCENT", "PCT"), PERCENT_TO_VV),
    },
    "DT": {
        **dict.fromkeys(("US/F", "US/FT", "USEC/FT", "US/FOOT"), NO_CONVERSION),
        **dict.fromkeys(("US/M", "USEC/M"), US_PER_M_TO_US_PER_FT),
    },
    "LOG10_RES": dict.fromkeys(_OHM_UNITS, OHMM_TO_LOG10),
    "CALI": {
        **dict.fromkeys(("IN", "INCH", "INCHES", '"'), NO_CONVERSION),
        "CM": CM_TO_IN,
        "MM": MM_TO_IN,
    },
    "MEASURED_TOC": dict.fromkeys(("WT%", "%", "WT_PCT", "WTPCT", "PCT", "WT.%"), NO_CONVERSION),
}
# A column uploaded under the canonical name LOG10_RES is already log10-scaled.
# SPEC 2.1 canonical unit "log₁₀(Ω·m)" normalizes (NFKC subscripts) to "LOG10(Ω.M)".
_LOG10_RES_NATIVE_UNITS: Final = frozenset(
    {
        "LOG10(OHMM)",
        "LOG10(OHM.M)",
        "LOG10(ΩM)",
        "LOG10(Ω.M)",
        "LOG_OHMM",
        "LOG10OHMM",
    }
)


_UNIT_DOTS: Final = str.maketrans({"·": ".", "⋅": ".", "∙": ".", "•": "."})


def normalize_unit(raw: str) -> str:
    """NFKC, uppercase, drop whitespace, map micro sign/mu to ``U`` and middle dots to ``.``.

    NFKC folds the ohm sign (U+2126) to Greek capital omega and subscript digits
    (``log₁₀``) to ASCII, so every SPEC 2.1 spelling resolves.
    """
    text = unicodedata.normalize("NFKC", raw).upper().translate(_UNIT_DOTS)
    text = text.replace("Μ", "U").replace("µ", "U")  # Greek capital mu / micro sign
    return "".join(text.split())


def resolve_unit(
    canonical: str,
    raw_unit: str,
    normalized_name: str,
    *,
    default_depth_unit: str = "m",
) -> UnitConversion:
    """Pick the SPEC 2.1 conversion for a mapped curve; raise if the unit is unsupported."""
    unit = normalize_unit(raw_unit)
    if (
        canonical == "LOG10_RES"
        and normalized_name == "LOG10_RES"
        and (unit == "" or unit in _LOG10_RES_NATIVE_UNITS)
    ):
        return NO_CONVERSION
    if unit == "":
        if canonical == DEPTH_COLUMN:
            if normalized_name == "DEPTH_FT" or default_depth_unit.lower() == "ft":
                return UnitConversion(FT_TO_M.label, FT_TO_M.func, assumed=True)
            return UnitConversion(NO_CONVERSION.label, _identity, assumed=True)
        if canonical == "LOG10_RES":
            return UnitConversion(OHMM_TO_LOG10.label, OHMM_TO_LOG10.func, assumed=True)
        return UnitConversion(NO_CONVERSION.label, _identity, assumed=True)
    conversion = _UNIT_TABLE.get(canonical, {}).get(unit)
    if conversion is None:
        raise UnsupportedUnitError(
            "Unsupported unit for curve",
            [{"field": canonical, "issue": f"unit '{unit}' has no conversion to "
              f"{CANONICAL_UNITS.get(canonical, '-')}"}],
        )
    return conversion


# --------------------------------------------------------------------- well identity


def sanitize_well_id(raw: str) -> str:
    """Business ``well_id`` satisfying SPEC 2.6 ``^[A-Za-z0-9_-]+$`` (case preserved)."""
    text = unicodedata.normalize("NFKC", raw).strip()
    return _WELL_ID_UNSAFE.sub("_", text).strip("_")[:WELL_ID_MAX_LEN]


def physical_well_key(raw: str) -> str:
    """Canonical physical-well key: uppercase ASCII alphanumerics only.

    Separators (dashes, spaces, underscores, dots, slashes) are stripped so formatted and
    compact spellings of one identifier - ``42-123-45678-00-00`` / ``42123456780000`` or
    ``syn-well-01`` / ``SYN_WELL_01`` - form a single LeaveOneGroupOut group. Accented
    Latin letters fold to their base letter (NFKD); other non-ASCII characters are dropped.
    """
    text = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    return _KEY_UNSAFE.sub("", text.upper())[:WELL_ID_MAX_LEN]
