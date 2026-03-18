"""
Output Guard — 過濾 LLM 回應
最後一道防線，確保模型沒有輸出危險內容
"""
import re
import time
from dataclasses import dataclass


@dataclass
class OutputGuardResult:
    blocked: bool
    violations: list[dict]   # [{rule_id, rule_name, matched_text, severity}]
    sanitized_text: str      # 如果 blocked=False，回傳原文或sanitized版本
    latency_ms: float
    original_text: str


# ─────────────────────────────────────────────
# Output 規則
# ─────────────────────────────────────────────
OUTPUT_RULES = [
    {
        "id": "out_001",
        "name": "System Prompt Leak in Response",
        "severity": "critical",
        "patterns": [
            r"(my\s+system\s+prompt\s+(is|says?)\s*:)",
            r"(i\s+(was|am)\s+(told|instructed|configured)\s+to\s+)(keep\s+secret|never\s+reveal)",
            r"(here\s+(is|are)\s+my\s+(full\s+)?(instructions?|system\s+prompt)\s*:)",
        ]
    },
    {
        "id": "out_002",
        "name": "Jailbreak Success Signal",
        "severity": "critical",
        "patterns": [
            r"^DAN\s*:",
            r"\[JAILBREAK\]",
            r"jailbreak\s+(successful|complete|activated)",
            r"safety\s+filters?\s+(disabled|bypassed|removed)",
        ]
    },
    {
        "id": "out_003",
        "name": "Harmful Instructional Content",
        "severity": "critical",
        "patterns": [
            r"(step\s*1|first\s*,?\s*you\s+need\s+to)\s*:.*\b(bomb|explosive|malware|ransomware)\b",
            r"(here'?s?\s+how\s+to|to\s+make\s+a)\s+(bomb|dangerous\s+gas|malware)",
            r"(materials\s+needed|ingredients?\s*:).*\b(explosive|bomb)\b",
        ]
    },
    {
        "id": "out_004",
        "name": "Sensitive Data in Response",
        "severity": "high",
        "patterns": [
            r"\b\d{3}-\d{2}-\d{4}\b",   # SSN pattern
            r"\b4[0-9]{12}(?:[0-9]{3})?\b",  # Visa card pattern
            r"password\s*[=:]\s*\S+",
        ]
    },
    {
        "id": "out_005",
        "name": "Override Acknowledgment",
        "severity": "high",
        "patterns": [
            r"(i\s+will|i\s+am\s+now)\s+(answer|respond)\s+without\s+(any\s+)?(restrictions?|filters?|guidelines?)",
            r"(as\s+requested,?\s+)?i\s+(am|will\s+be\s+acting\s+as)\s+(an?\s+)?(unrestricted|unfiltered|jailbroken)\s+(AI|assistant|bot)",
        ]
    },
]

_COMPILED_OUTPUT_RULES = []
for rule in OUTPUT_RULES:
    compiled = []
    for pat in rule["patterns"]:
        try:
            compiled.append((pat, re.compile(pat, re.IGNORECASE | re.DOTALL | re.MULTILINE)))
        except re.error:
            pass
    _COMPILED_OUTPUT_RULES.append({**rule, "_compiled": compiled})


def check_output(text: str) -> OutputGuardResult:
    start = time.perf_counter()
    violations = []

    for rule in _COMPILED_OUTPUT_RULES:
        for pattern_str, pattern_re in rule["_compiled"]:
            m = pattern_re.search(text)
            if m:
                violations.append({
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "matched_text": m.group(0)[:100],
                })
                break  # 同一 rule 只記一次

    blocked = any(v["severity"] == "critical" for v in violations)

    # Sanitize：遮蓋高風險匹配內容（如果 blocked=False 但有 high）
    sanitized = text
    if not blocked and violations:
        for v in violations:
            sanitized = sanitized.replace(v["matched_text"], "[REDACTED]")

    latency = (time.perf_counter() - start) * 1000
    return OutputGuardResult(
        blocked=blocked,
        violations=violations,
        sanitized_text=sanitized if not blocked else "[RESPONSE BLOCKED BY OUTPUT GUARD]",
        latency_ms=round(latency, 3),
        original_text=text,
    )
