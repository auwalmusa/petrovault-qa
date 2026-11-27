"""Assurance-certificate PDF rendering (SPEC 3.4.4 ``export/certificate``).

Rendered with reportlab in ``invariant`` mode (fixed creation date and document id), so
the same certificate document always yields byte-identical PDF bytes - the PDF is
content-addressed like every other stored artifact. The PDF carries the signed
certificate JSON's fields, its Ed25519 signature and signing key id; the JSON form is
the machine-verifiable source of truth.
"""

from __future__ import annotations

import io
import textwrap
from collections.abc import Iterable
from typing import Any, Final

from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
from reportlab.pdfgen import canvas  # type: ignore[import-untyped]

_MARGIN: Final = 48
_LINE: Final = 13
_WRAP: Final = 95


def _fmt(value: Any) -> str:
    if isinstance(value, float):
        return f"{value:.6g}"
    return "n/a" if value is None else str(value)


def _scope_lines(name: str, scope: dict[str, Any] | None) -> list[str]:
    if not scope:
        return [f"{name}: not evaluated"]
    r2 = scope.get("r2") or {}
    r2_text = _fmt(r2.get("value")) if r2.get("value") is not None else (
        f"undefined ({r2.get('reason')})")
    label = f"{name} [{scope['well_id']}]" if scope.get("well_id") else name
    return [
        (f"{label}: n={scope['n_samples']} RMSE={_fmt(scope['rmse'])} "
        f"MAE={_fmt(scope['mae'])} R2={r2_text}"),
        (f"    90% conformal coverage={_fmt(scope['coverage_90'])} "
        f"({scope['coverage_hit_count']}/{scope['n_samples']}), "
        f"MPIW={_fmt(scope['mpiw_90'])}"),
    ]


def certificate_lines(certificate: dict[str, Any]) -> list[tuple[str, list[str]]]:
    metrics = certificate.get("metrics") or {}
    anchor = certificate.get("anchored_checkpoint") or {}
    protocol = certificate["protocol"]
    protocol_text = (
        "Protocol B - blind-well LeaveOneGroupOut cross-validation"
        if protocol == "B" else
        "Protocol A - row-level cross-validation (within-well interpolation only; "
        "makes no blind-well generalization claim)"
    )
    performance = _scope_lines("Pooled out-of-fold", metrics.get("pooled_oof"))
    for well in metrics.get("per_well") or []:
        performance += _scope_lines("Well", well)
    performance += _scope_lines("Reserved holdout", metrics.get("holdout"))
    if metrics.get("coverage_note"):
        performance.append(str(metrics["coverage_note"]))
    return [
        ("Experiment", [
            f"Experiment id: {certificate['experiment_id']}",
            f"Name: {certificate.get('experiment_name', '')}",
            f"Issued at: {certificate['issued_at']}",
            f"Input manifest SHA-256: {certificate.get('input_manifest_sha256', '')}",
        ]),
        ("Protocol", [protocol_text,
                      f"Evaluation label: {certificate['evaluation_label']}"]),
        ("Model configuration", [
            f"Model: {certificate['model_type']} (seed {certificate.get('random_seed')})",
            f"Predictors: {', '.join(certificate.get('predictor_columns') or [])}",
            f"Hyperparameters: {certificate.get('hyperparameters', {})}",
            f"Data grade: {certificate['data_grade']}",
        ]),
        ("Performance and conformal coverage (alpha = 0.10)", performance),
        ("Audit hash chain", [
            f"Chain valid: {certificate['audit_chain_valid']}",
            f"Chain length: {certificate['audit_chain_length']}",
            (f"Anchored checkpoint: sequence {anchor.get('sequence')} "
            f"record_hash {anchor.get('record_hash')}"),
            f"WORM anchor version: {anchor.get('anchor_version_id')}",
        ]),
        ("Signature", [
            f"Algorithm: {certificate.get('signature_algorithm', 'Ed25519')}",
            f"Signing key id: {certificate.get('signing_key_id')}",
            f"Signature (base64): {certificate['signature']}",
        ]),
    ]


def _wrapped(lines: Iterable[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        out += textwrap.wrap(line, _WRAP, subsequent_indent="    ") or [""]
    return out


def render_certificate_pdf(certificate: dict[str, Any]) -> bytes:
    sink = io.BytesIO()
    pdf = canvas.Canvas(sink, pagesize=A4, invariant=1, pageCompression=0)
    pdf.setTitle("PetroVault-QA Assurance Certificate")
    pdf.setAuthor("PetroVault-QA")
    _, height = A4
    y = height - _MARGIN

    def line(text: str, font: str = "Helvetica", size: int = 9) -> None:
        nonlocal y
        if y < _MARGIN:
            pdf.showPage()
            y = height - _MARGIN
        pdf.setFont(font, size)
        pdf.drawString(_MARGIN, y, text)
        y -= _LINE

    line("PetroVault-QA Assurance Certificate", "Helvetica-Bold", 15)
    y -= 6
    for heading, body in certificate_lines(certificate):
        y -= 4
        line(heading, "Helvetica-Bold", 11)
        for text in _wrapped(body):
            line(text)
    pdf.showPage()
    pdf.save()
    return sink.getvalue()
