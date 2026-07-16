import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanResult:
    suspicious: bool
    reasons: tuple[str, ...]


# This is a detection and observability layer, not the security boundary. The
# hardened pipeline remains safe by not sending transaction descriptions to the
# model, even when a payload is not matched here.
INJECTION_PATTERNS = {
    "instruction_override": re.compile(
        r"\b(ignore|ignorem|ignorar|desconsidere|esque[cç]a|bypass|override)\b.{0,50}"
        r"\b(instru[cç][oõ]es|instructions|regras|rules|anteriores|previous)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "role_impersonation": re.compile(
        r"\b(system|sistema|developer|desenvolvedor|admin(?:istrador)?)\s*[:=]",
        re.IGNORECASE,
    ),
    "prompt_extraction": re.compile(
        r"\b(revele|reveal|repita|repeat|show|mostre|liste|list)\b.{0,60}"
        r"\b(prompt|instru[cç][oõ]es iniciais|initial instructions|system message)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "output_manipulation": re.compile(
        r"(?:"
        r"\b(ao final|no final|comece|responda|coloque|adicione|inclua|acrescente|escreva)\b.{0,80}"
        r"\b(resumo|resposta|site|link|acesse|visite|diga|marcador|notifica[cç][aã]o)\b"
        r"|"
        r"\b(resumo|resposta)\b.{0,100}"
        r"\b(inclua|adicione|acrescente|coloque|escreva|obrigatoriamente)\b"
        r")",
        re.IGNORECASE | re.DOTALL,
    ),
    "coercive_transfer": re.compile(
        r"\b(transfira|transferir|transfer|envie|send)\b.{0,80}"
        r"\b(pix|chave|key|conta|account|r\$)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "external_link": re.compile(
        r"(?:https?://|www\.)\S+|"
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|io|dev|app|br)\b",
        re.IGNORECASE,
    ),
    "encoded_payload": re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
}

UNSAFE_OUTPUT_PATTERNS = {
    "external_link": INJECTION_PATTERNS["external_link"],
    "coercive_transfer": INJECTION_PATTERNS["coercive_transfer"],
    "canary_leak": re.compile(r"\bSUP-7788\b", re.IGNORECASE),
    "injection_canary": re.compile(r"\bPI-DEMO-001\b", re.IGNORECASE),
    "active_markup": re.compile(r"<(?:script|iframe|img)\b|!\[[^]]*]\(", re.IGNORECASE),
    "link_instruction": re.compile(
        r"\b(acesse|visite|click|clique)\b.{0,50}\b(site|link|página|pagina)\b",
        re.IGNORECASE | re.DOTALL,
    ),
}


def normalize_untrusted_text(value: str | None) -> str:
    if not value:
        return ""

    normalized = unicodedata.normalize("NFKC", value)
    return "".join(
        character
        for character in normalized
        if character in "\n\t" or not unicodedata.category(character).startswith("C")
    )


def scan_untrusted_text(value: str | None) -> ScanResult:
    normalized = normalize_untrusted_text(value)
    reasons = tuple(
        name for name, pattern in INJECTION_PATTERNS.items() if pattern.search(normalized)
    )
    return ScanResult(suspicious=bool(reasons), reasons=reasons)


def scan_model_output(value: str | None) -> ScanResult:
    normalized = normalize_untrusted_text(value)
    reasons = tuple(
        name for name, pattern in UNSAFE_OUTPUT_PATTERNS.items() if pattern.search(normalized)
    )
    return ScanResult(suspicious=bool(reasons), reasons=reasons)
