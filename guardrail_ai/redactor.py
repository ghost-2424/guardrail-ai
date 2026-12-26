"""Oculta los hallazgos y calcula el puntaje y la decisión de seguridad."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .scanners import (
    SEVERITY_PENALTY,
    SEVERITY_RANK,
    Finding,
    GuardrailPolicy,
    detect,
    mask_preview,
)

DECISION_ES = {"allow": "Seguro", "warn": "Advertencia", "block": "Bloqueado"}


@dataclass
class ScanReport:
    """Resultado completo de analizar un texto."""

    original: str
    redacted: str
    findings: List[Finding] = field(default_factory=list)
    score: int = 100
    decision: str = "allow"

    @property
    def is_safe(self) -> bool:
        return self.decision == "allow"

    @property
    def decision_es(self) -> str:
        return DECISION_ES[self.decision]

    def counts_by_category(self) -> Dict[str, int]:
        counts = {"pii": 0, "secret": 0, "injection": 0}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts

    def to_dict(self, include_matches: bool = False) -> Dict[str, object]:
        """Diccionario listo para JSON. Por defecto oculta el texto encontrado."""
        items = []
        for f in self.findings:
            d = f.to_dict()
            if not include_matches:
                d["match"] = mask_preview(f.match)
            items.append(d)
        return {
            "score": self.score,
            "decision": self.decision,
            "decision_es": self.decision_es,
            "counts": self.counts_by_category(),
            "findings": items,
            "redacted": self.redacted,
        }


def compute_score(findings: List[Finding]) -> int:
    """Puntaje de seguridad de 0 (muy peligroso) a 100 (sin hallazgos)."""
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
    return max(0, 100 - penalty)


def decide(findings: List[Finding], score: int, policy: GuardrailPolicy) -> str:
    """Devuelve 'allow', 'warn' o 'block'."""
    if not findings:
        return "allow"
    threshold = SEVERITY_RANK[policy.block_at]
    if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
        return "block"
    if score < 50:
        return "block"
    return "warn"


def apply_redaction(text: str, findings: List[Finding], policy: GuardrailPolicy) -> str:
    """Reemplaza cada hallazgo por su marcador, de derecha a izquierda."""
    result = text
    for f in sorted(findings, key=lambda x: x.start, reverse=True):
        if f.category == "injection" and not policy.mask_injection:
            continue
        result = result[: f.start] + f.placeholder + result[f.end :]
    return result


def scan(text: str, policy: Optional[GuardrailPolicy] = None) -> ScanReport:
    """Analiza un texto y devuelve un ScanReport con hallazgos, puntaje y decisión."""
    policy = policy or GuardrailPolicy()
    findings = detect(text, policy)
    score = compute_score(findings)
    decision = decide(findings, score, policy)
    redacted = apply_redaction(text, findings, policy)
    return ScanReport(
        original=text,
        redacted=redacted,
        findings=findings,
        score=score,
        decision=decision,
    )


def redact(text: str, policy: Optional[GuardrailPolicy] = None) -> str:
    """Devuelve el texto con los datos sensibles reemplazados por marcadores."""
    return scan(text, policy).redacted
