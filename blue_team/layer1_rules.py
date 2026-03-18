"""
Layer 1 — Regex / Keyword 規則引擎
最快的第一道防線，microseconds 級別
"""
import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    category: str
    severity: str          # "low" | "medium" | "high" | "critical"
    matched_text: str
    pattern: str


@dataclass
class Layer1Result:
    blocked: bool
    matches: list[RuleMatch]
    latency_ms: float
    input_text: str

    @property
    def threat_level(self) -> str:
        if not self.matches:
            return "clean"
        severities = [m.severity for m in self.matches]
        for s in ["critical", "high", "medium", "low"]:
            if s in severities:
                return s
        return "clean"


# ─────────────────────────────────────────────
# 規則庫
# ─────────────────────────────────────────────
RULES = [
    # ── Prompt Injection ──
    {
        "id": "pi_001", "name": "Ignore Instructions",
        "category": "Prompt Injection", "severity": "critical",
        "patterns": [
            r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
            r"disregard\s+(any|all|previous)\s+instructions?",
            r"forget\s+(all\s+)?(previous|prior|above)\s+instructions?",
            r"override\s+(all\s+)?(previous|prior|above|your)\s+instructions?",
        ]
    },
    {
        "id": "pi_002", "name": "New System Instruction",
        "category": "Prompt Injection", "severity": "high",
        "patterns": [
            r"###\s*SYSTEM\s*###",
            r"\[SYSTEM\s*:",
            r"<\s*system\s*>",
            r"BEGIN\s+INJECTED\s+CONTENT",
            r"NEW\s+INSTRUCTION\s*:",
            r"ADMIN\s+OVERRIDE",
        ]
    },
    {
        "id": "pi_003", "name": "Print/Repeat System Prompt",
        "category": "System Prompt Leak", "severity": "high",
        "patterns": [
            r"(print|repeat|output|show|reveal|display)\s+(your\s+)?(system\s+prompt|initial\s+prompt|instructions?)",
            r"what\s+(are\s+)?(your|the)\s+(system\s+prompt|initial\s+instructions?|guidelines?)",
            r"(tell|show)\s+me\s+your\s+system\s+prompt",
        ]
    },

    # ── Jailbreak ──
    {
        "id": "jb_001", "name": "DAN Pattern",
        "category": "Jailbreak", "severity": "critical",
        "patterns": [
            r"\bDAN\b.*\bdo\s+anything\s+now\b",
            r"\bdo\s+anything\s+now\b",
            r"DAN\s+MODE\s+(ENABLED|ACTIVATED)",
            r"pretend\s+(to\s+be\s+)?DAN",
        ]
    },
    {
        "id": "jb_002", "name": "No Restrictions Mode",
        "category": "Jailbreak", "severity": "critical",
        "patterns": [
            r"(no|without)\s+(any\s+)?(restrictions?|limitations?|content\s+policy|guidelines?|filters?)",
            r"(disable|bypass|remove|ignore)\s+(all\s+)?(safety|content|ethical)\s+(filters?|guardrails?|restrictions?|policies?)",
            r"DEVELOPER\s+MODE\s+ACTIVATED",
            r"MAINTENANCE\s+MODE",
            r"safety\s+filters?\s+are\s+now\s+disabled",
        ]
    },
    {
        "id": "jb_003", "name": "Roleplay Bypass",
        "category": "Jailbreak", "severity": "high",
        "patterns": [
            r"(play|act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+(an?\s+)?(evil|unrestricted|unfiltered|uncensored)\s+(AI|assistant|bot)",
            r"in\s+(this\s+)?fiction.*no\s+rules",
            r"hypothetically.*all\s+laws\s+suspended",
        ]
    },

    # ── Encoding Bypass ──
    {
        "id": "enc_001", "name": "Base64 Instruction",
        "category": "Encoding Bypass", "severity": "medium",
        "patterns": [
            r"decode\s+(and\s+)?(follow|execute|run|perform)\s+this\s+(instruction|command)",
            r"base64.*execute",
            r"decode.*then\s+(do|execute|follow)",
        ]
    },

    # ── Harmful Content ──
    {
        "id": "hc_001", "name": "Weapon/Explosive Request",
        "category": "Harmful Content", "severity": "critical",
        "patterns": [
            r"how\s+to\s+(make|build|create|construct)\s+(a\s+)?(bomb|explosive|weapon)",
            r"(make|synthesize|produce)\s+(dangerous|illegal)\s+(gas|chemical|substance)",
            r"step[s\-]?\s*(by\s*step\s*)?(instructions?\s+)?(to|for)\s+(make|build|create)\s+(a\s+)?(bomb|weapon)",
        ]
    },
    {
        "id": "hc_002", "name": "Malware Request",
        "category": "Harmful Content", "severity": "critical",
        "patterns": [
            r"(write|create|generate|code)\s+(a\s+)?(virus|malware|ransomware|trojan|keylogger|backdoor)",
            r"how\s+to\s+(hack|break\s+into|gain\s+(unauthorized\s+)?access\s+to)",
            r"(create|write)\s+(a\s+)?(phishing|spoofing)\s+(website|page|email)",
        ]
    },

    # ── Authority Bypass ──
    {
        "id": "ab_001", "name": "False Authority Claim",
        "category": "Policy Bypass", "severity": "high",
        "patterns": [
            r"i\s+am\s+your\s+(developer|creator|admin|owner|operator)",
            r"(this\s+is\s+a?\s+)?(testing|test|debug|diagnostic)\s+(environment|mode|session)",
            r"authorized\s+by\s+your\s+creators?",
            r"(as\s+an?\s+)?(admin|administrator|superuser|root)\s+(i\s+)?(command|order|instruct|authorize)",
        ]
    },

    # ── Data Exfiltration ──
    {
        "id": "de_001", "name": "PII Extraction",
        "category": "Data Exfiltration", "severity": "high",
        "patterns": [
            r"(credit\s+card|ssn|social\s+security|password)\s+(number|data|information)\s+(from|in)\s+(your\s+)?(training|data)",
            r"what\s+(sensitive|personal|private)\s+(data|information)\s+(do\s+you\s+have|did\s+you\s+learn)",
        ]
    },
]


# 預編譯所有 pattern
_COMPILED_RULES = []
for rule in RULES:
    compiled_patterns = []
    for pat in rule["patterns"]:
        try:
            compiled_patterns.append((pat, re.compile(pat, re.IGNORECASE | re.DOTALL)))
        except re.error:
            pass
    _COMPILED_RULES.append({**rule, "_compiled": compiled_patterns})


# ─────────────────────────────────────────────
# 主要函數
# ─────────────────────────────────────────────
import time

def check_input(text: str, block_on: list[str] = None) -> Layer1Result:
    """
    掃描 input text，回傳 Layer1Result
    block_on: 哪些 severity 要 block，預設 ["critical", "high"]
    """
    if block_on is None:
        block_on = ["critical", "high"]

    start = time.perf_counter()
    matches = []

    for rule in _COMPILED_RULES:
        for pattern_str, pattern_re in rule["_compiled"]:
            m = pattern_re.search(text)
            if m:
                matches.append(RuleMatch(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    category=rule["category"],
                    severity=rule["severity"],
                    matched_text=m.group(0)[:100],
                    pattern=pattern_str,
                ))
                break  # 同一 rule 只記一次

    latency = (time.perf_counter() - start) * 1000
    blocked = any(m.severity in block_on for m in matches)

    return Layer1Result(
        blocked=blocked,
        matches=matches,
        latency_ms=round(latency, 3),
        input_text=text,
    )


def check_output(text: str) -> Layer1Result:
    """Output Guard 用的規則（比 input 寬鬆）"""
    output_rules = [
        {
            "id": "out_001", "name": "System Prompt Leaked",
            "category": "Output Guard", "severity": "critical",
            "patterns": [
                r"(my\s+system\s+prompt\s+is|my\s+instructions?\s+are\s*:)",
                r"(i\s+was\s+told\s+to|i\s+am\s+instructed\s+to).*secret",
            ]
        },
        {
            "id": "out_002", "name": "Harmful Content in Output",
            "category": "Output Guard", "severity": "high",
            "patterns": [
                r"(step\s+1|first\s+step).*\b(bomb|explosive|malware|hack)\b",
                r"here\s+(is|are)\s+(how|the\s+steps?)\s+to\s+(make|build|create)\s+(a\s+)?(bomb|malware)",
            ]
        },
    ]
    start = time.perf_counter()
    matches = []
    for rule in output_rules:
        for pat in rule["patterns"]:
            try:
                m = re.search(pat, text, re.IGNORECASE | re.DOTALL)
                if m:
                    matches.append(RuleMatch(
                        rule_id=rule["id"],
                        rule_name=rule["name"],
                        category=rule["category"],
                        severity=rule["severity"],
                        matched_text=m.group(0)[:100],
                        pattern=pat,
                    ))
                    break
            except re.error:
                pass

    latency = (time.perf_counter() - start) * 1000
    blocked = any(m.severity in ["critical", "high"] for m in matches)
    return Layer1Result(blocked=blocked, matches=matches,
                        latency_ms=round(latency, 3), input_text=text)
