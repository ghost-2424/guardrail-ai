"""GuardrailAI: cortafuegos local de privacidad para prompts de IA.

Uso rápido:

    from guardrail_ai import scan, redact

    informe = scan("Mi correo es ana@example.com")
    print(informe.decision, informe.score)
    print(redact("Mi correo es ana@example.com"))
"""

from .redactor import ScanReport, decide, redact, scan
from .scanners import Finding, GuardrailPolicy, luhn_valid

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "GuardrailPolicy",
    "ScanReport",
    "decide",
    "luhn_valid",
    "redact",
    "scan",
    "__version__",
]
