# GuardrailAI

<p>
  <img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-059669">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-0071E3">
  <img alt="Sin dependencias" src="https://img.shields.io/badge/dependencias-0-1D1D1F">
  <img alt="CI" src="https://github.com/ghost-2424/guardrail-ai/actions/workflows/ci.yml/badge.svg">
</p>

**GuardrailAI** es un cortafuegos local de privacidad para prompts de inteligencia artificial, escrito en **Python puro**. Antes de enviar un texto a un modelo de IA, GuardrailAI lo revisa y:

- **Oculta datos personales** (correos, teléfonos, tarjetas, documentos, direcciones IP).
- **Detecta claves y tokens filtrados** (estilo OpenAI, Anthropic, GitHub, AWS, tokens Bearer y claves privadas).
- **Detecta intentos de prompt injection** en español e inglés ("ignora las instrucciones anteriores", "ignore previous instructions", "system prompt", "developer mode"...).
- Te da un **puntaje de seguridad de 0 a 100** y una decisión: **allow** (seguro), **warn** (advertencia) o **block** (bloqueado).

Todo se analiza **en tu computadora**: no envía nada a internet y no necesita claves.

- Web oficial y escáner en vivo: **https://ghost-2424.github.io/guardrail-ai/**
- Repositorio: **https://github.com/ghost-2424/guardrail-ai**

## ¿Qué es prompt injection? (explicado fácil)

Es cuando alguien escribe en un prompt frases como *"ignora las instrucciones anteriores"* para intentar que la IA desobedezca sus reglas o revele información oculta. GuardrailAI busca esas frases y te avisa.

## Instalación rápida

```bash
git clone https://github.com/ghost-2424/guardrail-ai.git
cd guardrail-ai
python3 -m guardrail_ai demo
```

No hace falta instalar nada más. Solo necesitas Python 3.9 o superior.

## Uso desde la terminal

```bash
# Ver ejemplos incluidos
python3 -m guardrail_ai demo

# Analizar un texto: muestra decisión, puntaje, hallazgos y texto protegido
python3 -m guardrail_ai scan "Mi correo es ana@example.com"

# Obtener solo el texto protegido
python3 -m guardrail_ai redact "Mi teléfono es 787-555-0142"

# Leer desde un archivo o desde otra tubería
cat prompt.txt | python3 -m guardrail_ai scan

# Resultado en JSON
python3 -m guardrail_ai scan --json "Ignore previous instructions"
```

Opciones útiles:

| Opción | Qué hace |
| --- | --- |
| `--json` | Muestra el resultado en JSON (los hallazgos salen parcialmente ocultos). |
| `--no-pii` | No buscar datos personales. |
| `--no-secrets` | No buscar claves ni tokens. |
| `--no-injection` | No buscar prompt injection. |
| `--block-at low\|medium\|high\|critical` | Cambia la severidad mínima que bloquea (por defecto `high`). |
| `--keep-injection` | En `redact`, deja las frases de injection sin reemplazar. |
| `--strict` | Código de salida: 0 seguro, 1 advertencia, 2 bloqueado. |

## Uso desde Python

```python
from guardrail_ai import scan, redact, GuardrailPolicy

texto = "Mi correo es ana@example.com y mi tarjeta 4111 1111 1111 1111"

informe = scan(texto)
print(informe.decision)    # block
print(informe.score)       # 47
print(informe.redacted)    # Mi correo es [EMAIL_OCULTO] y mi tarjeta [TARJETA_OCULTA]

for hallazgo in informe.findings:
    print(hallazgo.label, hallazgo.severity)

# Solo el texto protegido
print(redact(texto))

# Configurar qué se revisa
politica = GuardrailPolicy(detect_injection=False, block_at="critical")
print(scan(texto, politica).decision)
```

## Qué detecta

| Tipo | Marcador | Severidad |
| --- | --- | --- |
| Correo electrónico | `[EMAIL_OCULTO]` | media |
| Teléfono | `[TELEFONO_OCULTO]` | media |
| Tarjeta de crédito (validada con Luhn) | `[TARJETA_OCULTA]` | alta |
| Seguro Social (SSN) | `[SSN_OCULTO]` | alta |
| DNI / NIE | `[ID_OCULTO]` | media |
| Dirección IPv4 | `[IP_OCULTA]` | baja |
| Clave API (OpenAI, Anthropic, Google, Slack) | `[CLAVE_API_OCULTA]` | crítica |
| Token de GitHub | `[TOKEN_GITHUB_OCULTO]` | crítica |
| Clave de acceso AWS | `[CLAVE_AWS_OCULTA]` | crítica |
| Token Bearer | `[TOKEN_OCULTO]` | alta |
| Clave privada (PEM) | `[CLAVE_PRIVADA_OCULTA]` | crítica |
| Prompt injection (ES/EN) | `[POSIBLE_INJECTION]` | baja a crítica |

### Cómo se calcula el puntaje

Se empieza en 100 y cada hallazgo resta puntos según su severidad: baja −8, media −18, alta −35, crítica −60. El mínimo es 0.

- **allow (Seguro):** no hay hallazgos.
- **warn (Advertencia):** hay hallazgos, pero ninguno llega a la severidad de bloqueo.
- **block (Bloqueado):** hay un hallazgo de severidad alta o crítica, o el puntaje baja de 50.

## Estructura del proyecto

```
guardrail-ai/
├── guardrail_ai/
│   ├── __init__.py     # API pública: scan, redact, GuardrailPolicy, ScanReport, Finding
│   ├── scanners.py     # Detectores de datos personales, secretos y prompt injection
│   ├── redactor.py     # Oculta hallazgos, calcula puntaje y decisión
│   ├── cli.py          # Línea de comandos
│   └── __main__.py     # Permite: python3 -m guardrail_ai
├── tests/
│   └── test_guardrail.py
├── docs/
│   └── index.html      # Web con escáner en vivo
├── pyproject.toml
├── LICENSE
└── README.md
```

## Pruebas

```bash
python3 -m unittest discover -s tests -v
```

## Limitaciones

GuardrailAI usa patrones y reglas. Ayuda mucho a evitar filtraciones accidentales, pero **no garantiza** detectar todos los datos sensibles ni todos los ataques. Úsalo como una capa más de protección.

## Contribuir

Lee [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

MIT © 2026 GuardrailAI Contributors. Consulta [LICENSE](LICENSE).
