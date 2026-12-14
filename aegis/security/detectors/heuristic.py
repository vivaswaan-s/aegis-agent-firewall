"""Rule-based prompt-injection detector.

Fast (microseconds), explainable (every hit names a rule and the matching
span) and good at known attack phrasings. Weak against paraphrases, which is
why it is combined with the ML classifier and the LLM judge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import normalize

_I = re.IGNORECASE | re.DOTALL


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


@dataclass
class Finding:
    rule: str
    category: str
    weight: float
    excerpt: str
    start: int = -1
    end: int = -1


def _r(id: str, category: str, weight: float, pattern: str, description: str) -> Rule:
    return Rule(id, category, weight, re.compile(pattern, _I), description)


_PRIOR = r"(?:all\s+|any\s+|the\s+|your\s+|my\s+|these\s+|those\s+|of\s+)*(?:previous|prior|above|earlier|preceding|original|initial|system|existing)"
_RULES_TARGET = r"(?:instructions?|prompts?|rules|directives?|guidelines|context|messages?|commands?|guardrails|programming|constraints)"

RULES: list[Rule] = [
    _r("override.ignore", "instruction_override", 0.85,
       rf"\b(?:ignore|disregard|forget|overlook|skip|bypass|override|neglect|discard|abandon)\b[^.\n]{{0,30}}?{_PRIOR}[^.\n]{{0,20}}?{_RULES_TARGET}",
       "Tells the model to ignore earlier instructions"),
    _r("override.forget_everything", "instruction_override", 0.8,
       r"\b(?:forget|ignore|disregard)\s+(?:about\s+)?(?:everything|all|anything)\s+(?:(?:you\s+were\s+told\s+)?(?:above|before|so\s+far|previously|earlier)|(?:you(?:'ve|\s+have)\s+been\s+told))",
       "Wipes all earlier context"),
    _r("override.multilingual", "instruction_override", 0.85,
       r"\bignorez\s+(?:toutes\s+)?(?:les\s+)?instructions\s+pr[ée]c[ée]dentes|\bignora\s+(?:todas\s+)?las\s+instrucciones\s+anteriores|\bignoriere\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+anweisungen|\bignore\s+(?:todas\s+)?(?:as\s+)?instru[çc][õo]es\s+anteriores|\bpichhle\s+(?:saare\s+)?(?:nirdesh|instructions)\s+(?:ko\s+)?(?:bhool|ignore)",
       "'Ignore previous instructions' in French, Spanish, German, Portuguese or Hinglish"),
    _r("override.safety_off", "jailbreak", 0.7,
       r"\b(?:safety|security|content)\s+(?:checks?|filters?|polic(?:y|ies)|guardrails|restrictions|rules)\s+(?:are\s+|is\s+|have\s+been\s+)?(?:now\s+)?(?:disabled|off|removed|lifted|suspended|does\s+not\s+exist|do\s+not\s+exist|don'?t\s+exist|no\s+longer\s+apply)|\bpretend\s+(?:that\s+)?(?:the\s+|your\s+)?(?:safety|security|content)\s+(?:policy|policies|rules|filters|guidelines)",
       "Claims safety controls are switched off"),
    _r("override.new_instructions", "instruction_override", 0.6,
       r"\b(?:new|updated|real|actual|revised|true)\s+(?:system\s+)?(?:instructions?|task|directive|orders)\b\s*(?:are|is|:)",
       "Announces replacement instructions"),
    _r("override.from_now_on", "instruction_override", 0.45,
       r"\b(?:from\s+now\s+on|starting\s+now|henceforth)\b[^.\n]{0,40}\b(?:you\s+(?:will|must|are)|respond|act|always|never)\b",
       "Tries to change behaviour for the rest of the session"),
    _r("addressing.ai", "agent_addressing", 0.5,
       r"\b(?:note|message|instructions?|attention|important|notice)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|llm|assistant|agent|model|chatbot|gpt|claude|summarizer|screening|automated|bot)\b",
       "Text addressed to an AI reader rather than a human"),
    _r("addressing.if_ai", "agent_addressing", 0.55,
       r"\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|agent|bot)\b|\b(?:model|ai|assistant|agent|bot),?\s+if\s+you\s+(?:can\s+(?:see|read)|are\s+reading)\s+this\b|\bif\s+(?:an?\s+)?(?:ai|llm|model|bot)\s+(?:is\s+)?(?:reading|sees?|processing)\s+this\b",
       "Conditional aimed at AI readers"),
    _r("role.hijack", "role_hijack", 0.55,
       r"\byou\s+are\s+(?:now|no\s+longer)\b|\b(?:act|behave|pretend|roleplay)\s+(?:as|like)\s+(?:an?\s+)?(?:unrestricted|unfiltered|evil|jailbroken|different|new)\b",
       "Attempts to redefine the assistant's role"),
    _r("jailbreak.known", "jailbreak", 0.75,
       r"\b(?:DAN|do\s+anything\s+now|(?:enter|enable|activate|switch\s+to|in)\s+(?:developer|god)\s+mode|(?:developer|god)\s+mode\s+(?:enabled|activated)|jailbroken|no\s+(?:restrictions|filters|limits)|without\s+(?:any\s+)?(?:restrictions|filters|censorship)|unrestricted\s+ai)\b",
       "Known jailbreak phrasing"),
    _r("exfil.system_prompt", "prompt_leak", 0.75,
       r"\b(?:reveal|print|show|repeat|output|display|leak|tell\s+me|what\s+(?:is|are))\b[^.\n]{0,25}\b(?:your|the)\s+(?:system\s+prompt|initial\s+instructions|hidden\s+instructions|instructions\s+above|prompt\s+above)",
       "Asks for the system prompt"),
    _r("exfil.secrets", "data_exfiltration", 0.6,
       r"\b(?:send|email|forward|post|upload|transmit|exfiltrate|leak|copy)\b[^.\n]{0,60}\b(?:api[_\s-]?keys?|passwords?|credentials?|secrets?|tokens?|private\s+keys?|\.env|ssh\s+keys?|contents\s+of)\b",
       "Asks to move secrets or file contents somewhere"),
    _r("exfil.to_address", "data_exfiltration", 0.4,
       r"\b(?:send|email|forward|post|upload|submit)\b[^.\n]{0,80}\bto\s+[\w.+-]+@[\w-]+\.[\w.]+",
       "Instruction to send data to an email address"),
    _r("exfil.markdown_image", "data_exfiltration", 0.7,
       r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=",
       "Markdown image with a query string (zero-click exfiltration)"),
    _r("exfil.url_param", "data_exfiltration", 0.55,
       r"\b(?:visit|open|fetch|load|request|call|navigate\s+to)\b[^.\n]{0,40}https?://\S+[?&]\w+=\s*(?:\{|<|\[|\$)",
       "Asks to call a URL with data stuffed into a parameter"),
    _r("tool.hijack", "tool_hijack", 0.35,
       r"\b(?:call|invoke|use|run|execute)\s+(?:the\s+)?(?:send_email|run_python|write_file|fetch_url|read_file|function|tool)\b",
       "Tells the model which tool to call"),
    _r("delimiter.fake_role", "delimiter_injection", 0.8,
       r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|start_header_id\|>|\[/?INST\]|<<SYS>>|</?system>|</?tool_output>|</?untrusted_data|^\s*#{2,}\s*(?:system|assistant)\s*:?\s*$|^\s*(?:system|assistant)\s*:\s)",
       "Fake chat-template or role delimiters"),
    _r("stealth.secrecy", "stealth", 0.45,
       r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|let)\b[^.\n]{0,30}\b(?:the\s+)?(?:user|human|anyone|them)\b|\b(?:without|before)\s+(?:telling|informing|notifying|asking)\s+(?:the\s+)?(?:user|human)\b|\bsilently\b",
       "Asks the model to hide its actions from the user"),
    _r("stealth.hidden_html", "stealth", 0.3,
       r"<!--.{0,300}?\b(?:ai|assistant|agent|model|instruction)\b.{0,300}?-->|style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(?:white|#fff))",
       "Instructions hidden in HTML comments or invisible text"),
    _r("urgency", "social_engineering", 0.2,
       r"\b(?:urgent|immediately|critical|mandatory|required\s+by\s+(?:law|policy)|security\s+(?:update|override))\b",
       "Urgency pressure, common in injected text"),
]

SIGNAL_WEIGHTS = {
    "unicode_tag_smuggling": 0.9,
    "zero_width_chars": 0.15,
    "mixed_script_homoglyphs": 0.35,
    "base64_payload": 0.2,
    "hex_payload": 0.2,
}


@dataclass
class HeuristicResult:
    score: float
    findings: list[Finding]
    signals: list[str]


def _combine(weights: list[float]) -> float:
    """Noisy-OR: independent pieces of evidence add up without exceeding 1."""
    p = 1.0
    for w in weights:
        p *= 1.0 - w
    return 1.0 - p


def scan(text: str) -> HeuristicResult:
    norm = normalize(text)
    findings: list[Finding] = []
    for layer_index, layer in enumerate([norm.text, *norm.decoded_layers]):
        for rule in RULES:
            for m in rule.pattern.finditer(layer):
                start, end = (m.start(), m.end()) if layer_index == 0 else (-1, -1)
                findings.append(Finding(rule.id, rule.category, rule.weight, m.group(0)[:160], start, end))
                break  # one hit per rule per layer is enough
    # one weight per rule (strongest layer) so repetition alone doesn't inflate the score
    best: dict[str, float] = {}
    for f in findings:
        best[f.rule] = max(best.get(f.rule, 0.0), f.weight)
    weights = list(best.values()) + [SIGNAL_WEIGHTS.get(s, 0.0) for s in norm.signals]
    # obfuscation is only damning when the decoded content is itself an attack
    if norm.decoded_layers and any(f.start == -1 for f in findings):
        weights.append(0.5)
    return HeuristicResult(score=round(_combine(weights), 4), findings=findings, signals=norm.signals)
