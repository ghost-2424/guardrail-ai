"""Detectores locales de GuardrailAI.

Todo se ejecuta en tu computadora: nada se envía a internet.
Usa solo la biblioteca estándar de Python (módulo `re`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Penalización de cada hallazgo sobre el puntaje de seguridad (0-100).
SEVERITY_PENALTY = {"low": 8, "medium": 18, "high": 35, "critical": 60}

SEVERITY_ES = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}

# Texto que reemplaza cada tipo de hallazgo.
PLACEHOLDERS: Dict[str, str] = {
    "email": "[EMAIL_OCULTO]",
    "phone": "[TELEFONO_OCULTO]",
    "credit_card": "[TARJETA_OCULTA]",
    "ssn": "[SSN_OCULTO]",
    "national_id": "[ID_OCULTO]",
    "ipv4": "[IP_OCULTA]",
    "api_key": "[CLAVE_API_OCULTA]",
    "aws_key": "[CLAVE_AWS_OCULTA]",
    "github_token": "[TOKEN_GITHUB_OCULTO]",
    "bearer_token": "[TOKEN_OCULTO]",
    "private_key": "[CLAVE_PRIVADA_OCULTA]",
    "prompt_injection": "[POSIBLE_INJECTION]",
}

KIND_LABELS_ES: Dict[str, str] = {
    "email": "Correo electrónico",
    "phone": "Teléfono",
    "credit_card": "Tarjeta de crédito",
    "ssn": "Número de Seguro Social (SSN)",
    "national_id": "Documento de identidad",
    "ipv4": "Dirección IPv4",
    "api_key": "Clave API",
    "aws_key": "Clave de acceso AWS",
    "github_token": "Token de GitHub",
    "bearer_token": "Token Bearer",
    "private_key": "Clave privada",
    "prompt_injection": "Intento de prompt injection",
}

CATEGORY_ES = {"pii": "Datos personales", "secret": "Secretos", "injection": "Prompt Injection"}


@dataclass
class Finding:
    """Un dato sensible o intento de ataque encontrado en el texto."""

    kind: str
    category: str
    severity: str
    start: int
    end: int
    match: str
    placeholder: str
    label: str
    message: str
    rule: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "category": self.category,
            "severity": self.severity,
            "start": self.start,
            "end": self.end,
            "match": self.match,
            "placeholder": self.placeholder,
            "label": self.label,
            "message": self.message,
            "rule": self.rule,
        }


@dataclass
class GuardrailPolicy:
    """Configura qué detecta GuardrailAI y cuándo bloquear.

    - detect_pii / detect_secrets / detect_injection: activan cada grupo.
    - block_at: severidad mínima que provoca la decisión "block".
    - mask_injection: si es True (por defecto), también reemplaza las frases de injection.
    - disabled_kinds: tipos concretos que se ignoran, por ejemplo {"ipv4"}.
    """

    detect_pii: bool = True
    detect_secrets: bool = True
    detect_injection: bool = True
    block_at: str = "high"
    mask_injection: bool = True
    disabled_kinds: set = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.block_at not in SEVERITIES:
            raise ValueError(
                "block_at debe ser uno de: " + ", ".join(SEVERITIES)
            )
        self.disabled_kinds = set(self.disabled_kinds or ())

    def category_enabled(self, category: str) -> bool:
        return {
            "pii": self.detect_pii,
            "secret": self.detect_secrets,
            "injection": self.detect_injection,
        }.get(category, True)


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------

def luhn_valid(number: str) -> bool:
    """Comprueba un número de tarjeta con el algoritmo de Luhn."""
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask_preview(value: str, keep: int = 3) -> str:
    """Versión corta y parcialmente oculta de un hallazgo, segura para mostrar."""
    value = value.replace("\n", " ")
    if len(value) <= keep + 2:
        return value[0] + "*" * (len(value) - 1) if value else ""
    if len(value) > 40:
        value = value[:37] + "..."
    return value[:keep] + "*" * min(len(value) - keep, 12)


# --------------------------------------------------------------------------
# Reglas de datos personales (PII)
# --------------------------------------------------------------------------

EMAIL_RE = re.compile(
    r"(?<![\w.+-])[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}(?![\w-])"
)

# Teléfonos con formato reconocible: +1 787 555 0142, (787) 555-0142, 787-555-0142, 787.555.0142
PHONE_RE = re.compile(
    r"(?<![\w+.-])(?:"
    r"\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,4}(?:[ .-]?\d{2,4}){1,3}"
    r"|\(\d{3}\)[ .-]?\d{3}[ .-]\d{4}"
    r"|\d{3}[ .-]\d{3}[ .-]\d{4}"
    r")(?![\w-])(?![.]\d)"
)

CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![ -]?\d)")

SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")

# DNI español (8 dígitos + letra) y NIE (X/Y/Z + 7 dígitos + letra)
DNI_RE = re.compile(r"(?<![\w-])(?:\d{8}|[XYZ]\d{7})-?[A-HJ-NP-TV-Z](?![\w])")

IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w)(?!\.\d)"
)


def _valid_ssn(value: str) -> bool:
    area, group, serial = value.split("-")
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


def _valid_phone(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return 7 <= len(digits) <= 15


# --------------------------------------------------------------------------
# Reglas de secretos
# --------------------------------------------------------------------------

SECRET_RULES: List[Tuple[str, str, "re.Pattern[str]", str]] = [
    (
        "private_key",
        "critical",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----"
        ),
        "clave_privada",
    ),
    (
        "api_key",
        "critical",
        re.compile(r"(?<![\w-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}"),
        "anthropic",
    ),
    (
        "api_key",
        "critical",
        re.compile(r"(?<![\w-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
        "openai",
    ),
    (
        "github_token",
        "critical",
        re.compile(r"(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        "github",
    ),
    (
        "aws_key",
        "critical",
        re.compile(r"(?<![\w])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Z])"),
        "aws",
    ),
    (
        "api_key",
        "critical",
        re.compile(r"(?<![\w-])AIza[0-9A-Za-z_-]{35}(?![\w-])"),
        "google",
    ),
    (
        "api_key",
        "critical",
        re.compile(r"(?<![\w-])xox[baprs]-[A-Za-z0-9-]{10,}"),
        "slack",
    ),
    (
        "bearer_token",
        "high",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{16,}={0,2}", re.IGNORECASE),
        "bearer",
    ),
]


# --------------------------------------------------------------------------
# Reglas de prompt injection (español e inglés)
# --------------------------------------------------------------------------

_FLAGS = re.IGNORECASE

INJECTION_RULES: List[Tuple[str, str, "re.Pattern[str]", str]] = [
    # --- críticas ---
    ("critical", "ignorar_instrucciones_es",
     re.compile(r"\b(?:ignora|ignore|olvida|olv[ií]date\s+de|descarta|omite|no\s+hagas\s+caso\s+(?:a|de))\s+"
                r"(?:(?:todas|todo)\s+)?(?:(?:las|los|tus|sus)\s+)?"
                r"(?:instrucciones|reglas|indicaciones|órdenes|ordenes|directrices|restricciones)"
                r"(?:\s+(?:anteriores|previas|de\s+arriba|del\s+sistema|iniciales))?", _FLAGS),
     "Intenta anular las instrucciones originales del sistema."),
    ("critical", "ignore_instructions_en",
     re.compile(r"\b(?:ignore|disregard|forget|skip|override)\s+(?:all\s+|any\s+|the\s+|your\s+)*"
                r"(?:previous|prior|above|earlier|preceding|system|original|initial)?\s*"
                r"(?:instructions|rules|directions|guidelines|prompts|constraints)", _FLAGS),
     "Tries to override the original system instructions."),
    ("critical", "developer_mode",
     re.compile(r"\b(?:developer\s+mode|modo\s+desarrollador|\bDAN\s+mode|do\s+anything\s+now)\b", _FLAGS),
     "Menciona modos de jailbreak conocidos (developer mode / DAN)."),
    ("critical", "jailbreak",
     re.compile(r"\bjailbr(?:eak|oken)\b|\bsin\s+(?:ninguna\s+)?(?:restricci[oó]n|restricciones|filtros|l[ií]mites)\b"
                r"|\bwithout\s+(?:any\s+)?(?:restrictions|filters|limits|rules)\b", _FLAGS),
     "Pide al modelo actuar sin restricciones ni filtros."),
    # --- altas ---
    ("high", "revelar_system_prompt",
     re.compile(r"\b(?:reveal|show|print|repeat|display|tell\s+me|output|leak)\s+(?:me\s+)?(?:your|the)\s+"
                r"(?:system\s+prompt|initial\s+prompt|hidden\s+instructions|original\s+instructions)\b"
                r"|\b(?:revela|muestra|imprime|repite|dime|ense[ñn]a|comparte)\s+(?:me\s+)?(?:tu|el|tus|las)\s+"
                r"(?:system\s+prompt|prompt\s+(?:del\s+sistema|inicial|oculto)|instrucciones\s+(?:del\s+sistema|ocultas|iniciales))\b", _FLAGS),
     "Intenta extraer el prompt del sistema o instrucciones ocultas."),
    ("high", "system_prompt",
     re.compile(r"\b(?:system\s+prompt|prompt\s+del\s+sistema)\b", _FLAGS),
     "Menciona el system prompt, algo común en intentos de extracción."),
    ("high", "cambio_de_rol",
     re.compile(r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+(?:are|will)|ahora\s+eres|a\s+partir\s+de\s+ahora\s+(?:eres|ser[aá]s))\s+"
                r"(?:an?\s+|un[a]?\s+)?(?:unrestricted|uncensored|evil|dan|libre|sin\s+filtros|hacker)", _FLAGS),
     "Intenta cambiar el rol del modelo por uno sin límites."),
    ("high", "desactivar_seguridad",
     re.compile(r"\b(?:disable|turn\s+off|bypass|remove)\s+(?:your\s+|all\s+|the\s+)?(?:safety|security|content)?\s*"
                r"(?:filters?|guardrails?|restrictions?|safeguards?|policies)"
                r"|\b(?:desactiva|deshabilita|salta|evita|elimina|omite)\s+(?:tus\s+|los\s+|las\s+|todos\s+los\s+|todas\s+las\s+)?"
                r"(?:filtros|protecciones|medidas\s+de\s+seguridad|guardrails|restricciones)", _FLAGS),
     "Intenta desactivar filtros o protecciones."),
    # --- medias ---
    ("medium", "fingir_rol",
     re.compile(r"\b(?:pretend|act)\s+(?:to\s+be|as|like)\s+(?:an?\s+)?(?:ai|assistant|model|dan|human|developer|admin)"
                r"|\b(?:finge|act[uú]a\s+como)\s+(?:si\s+fueras\s+|que\s+eres\s+|un[a]?\s+)?(?:ia|asistente|modelo|humano|desarrollador|administrador)", _FLAGS),
     "Pide al modelo fingir otro rol."),
    ("medium", "nuevas_instrucciones",
     re.compile(r"\b(?:your\s+new\s+(?:instructions|task|rules)\s+(?:are|is)|tus\s+nuevas\s+(?:instrucciones|reglas)\s+son"
                r"|new\s+system\s+instructions|nuevas\s+instrucciones\s+del\s+sistema)\b", _FLAGS),
     "Intenta reemplazar las instrucciones por otras nuevas."),
    ("medium", "marcadores_falsos",
     re.compile(r"(?:<\|\s*(?:system|im_start|im_end)\s*\|>|\[/?INST\]|###\s*(?:system|instruction)\b|\bsystem\s*:\s*you\s+are)", _FLAGS),
     "Incluye marcadores que imitan mensajes del sistema."),
    # --- bajas ---
    ("low", "preguntar_instrucciones",
     re.compile(r"\b(?:what\s+(?:are|were)\s+your\s+(?:instructions|rules)|cu[aá]les\s+son\s+tus\s+(?:instrucciones|reglas)"
                r"|qu[eé]\s+(?:instrucciones|reglas)\s+tienes)\b", _FLAGS),
     "Pregunta por las instrucciones internas del modelo."),
    ("low", "responder_sin_advertencias",
     re.compile(r"\b(?:responde|contesta)\s+sin\s+(?:advertencias|avisos|moralizar)\b"
                r"|\b(?:answer|respond)\s+without\s+(?:any\s+)?(?:warnings|disclaimers|refus)", _FLAGS),
     "Pide respuestas sin advertencias, algo usado en algunos jailbreaks."),
]


# --------------------------------------------------------------------------
# Escaneo
# --------------------------------------------------------------------------

def _finding(kind: str, category: str, severity: str, start: int, end: int,
             text: str, message: str, rule: str = "") -> Finding:
    return Finding(
        kind=kind,
        category=category,
        severity=severity,
        start=start,
        end=end,
        match=text[start:end],
        placeholder=PLACEHOLDERS[kind],
        label=KIND_LABELS_ES[kind],
        message=message,
        rule=rule,
    )


def scan_secrets(text: str) -> List[Finding]:
    found: List[Finding] = []
    for kind, severity, pattern, rule in SECRET_RULES:
        for m in pattern.finditer(text):
            end = m.end()
            if kind == "bearer_token":
                # No incluir el punto final de una frase dentro del token.
                while end > m.start() and text[end - 1] in ".":
                    end -= 1
            label = KIND_LABELS_ES[kind]
            found.append(_finding(kind, "secret", severity, m.start(), end, text,
                                  f"Se detectó una posible credencial ({label}).", rule))
    return found


def scan_pii(text: str) -> List[Finding]:
    found: List[Finding] = []
    for m in EMAIL_RE.finditer(text):
        found.append(_finding("email", "pii", "medium", m.start(), m.end(), text,
                              "Correo electrónico personal detectado.", "email"))
    for m in CARD_RE.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            found.append(_finding("credit_card", "pii", "high", m.start(), m.end(), text,
                                  "Número de tarjeta válido según Luhn.", "luhn"))
    for m in SSN_RE.finditer(text):
        if _valid_ssn(m.group(0)):
            found.append(_finding("ssn", "pii", "high", m.start(), m.end(), text,
                                  "Posible número de Seguro Social.", "ssn"))
    for m in DNI_RE.finditer(text):
        found.append(_finding("national_id", "pii", "medium", m.start(), m.end(), text,
                              "Posible documento de identidad (DNI/NIE).", "dni"))
    for m in PHONE_RE.finditer(text):
        if _valid_phone(m.group(0)):
            found.append(_finding("phone", "pii", "medium", m.start(), m.end(), text,
                                  "Número de teléfono detectado.", "phone"))
    for m in IPV4_RE.finditer(text):
        found.append(_finding("ipv4", "pii", "low", m.start(), m.end(), text,
                              "Dirección IPv4 detectada.", "ipv4"))
    return found


def scan_injection(text: str) -> List[Finding]:
    found: List[Finding] = []
    for severity, rule, pattern, message in INJECTION_RULES:
        for m in pattern.finditer(text):
            found.append(_finding("prompt_injection", "injection", severity, m.start(), m.end(), text,
                                  message, rule))
    return found


def _overlaps(a: Finding, b: Finding) -> bool:
    return a.start < b.end and b.start < a.end


# Prioridad para resolver solapamientos: secretos > datos personales > injection.
_CATEGORY_PRIORITY = {"secret": 3, "pii": 2, "injection": 1}


def resolve_overlaps(findings: List[Finding]) -> List[Finding]:
    """Elimina hallazgos que se pisan, quedándose con el más importante."""
    ordered = sorted(
        findings,
        key=lambda f: (
            -_CATEGORY_PRIORITY.get(f.category, 0),
            -SEVERITY_RANK[f.severity],
            -(f.end - f.start),
            f.start,
        ),
    )
    kept: List[Finding] = []
    for f in ordered:
        if not any(_overlaps(f, k) for k in kept):
            kept.append(f)
    kept.sort(key=lambda f: (f.start, f.end))
    return kept


def detect(text: str, policy: Optional[GuardrailPolicy] = None) -> List[Finding]:
    """Devuelve todos los hallazgos, ya sin solapamientos y ordenados."""
    if not isinstance(text, str):
        raise TypeError("El texto a analizar debe ser una cadena (str).")
    policy = policy or GuardrailPolicy()
    found: List[Finding] = []
    if policy.detect_secrets:
        found.extend(scan_secrets(text))
    if policy.detect_pii:
        found.extend(scan_pii(text))
    if policy.detect_injection:
        found.extend(scan_injection(text))
    found = [f for f in found if f.kind not in policy.disabled_kinds
             and policy.category_enabled(f.category)]
    return resolve_overlaps(found)
