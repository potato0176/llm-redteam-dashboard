"""
Layer 2 — DistilBERT 分類器
整合你在 ai-security-eval 專案訓練的模型
路徑：E:\\AI\\workshop\\ai-security-eval\\models\\distilbert_injection_classifier
Fallback：如果模型不存在，用 keyword heuristic 模擬
"""
import time
import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class Layer2Result:
    blocked: bool
    label: str              # "INJECTION" | "SAFE"
    score: float            # 0.0 ~ 1.0，越高越危險
    confidence: float       # 模型信心度
    latency_ms: float
    model_used: str         # "distilbert" | "heuristic_fallback"
    input_text: str


# ─────────────────────────────────────────────
# 模型載入（lazy，只在第一次 call 時載入）
# ─────────────────────────────────────────────
_pipeline = None
_model_path = None
_using_fallback = False
_load_attempted = False   # 只嘗試一次，避免重複 warning


def _load_model(model_path: Optional[str] = None):
    global _pipeline, _model_path, _using_fallback, _load_attempted

    if _pipeline is not None:
        return  # 已載入
    if _load_attempted:
        return  # 已嘗試過（包含 fallback），不再重試

    # 搜尋模型路徑（依優先順序）
    candidates = []
    if model_path:
        candidates.append(model_path)
    candidates += [
        # 你的 ai-security-eval 專案路徑
        r"E:\AI\workshop\ai-security-eval\models\distilbert_injection_classifier",
        "./models/distilbert_injection_classifier",
        os.path.join(os.path.dirname(__file__), "..", "models", "distilbert_injection_classifier"),
        # HuggingFace Hub fallback（需要網路）
        "deepset/prompt-injections",
    ]

    for path in candidates:
        try:
            from transformers import pipeline as hf_pipeline
            _pipeline = hf_pipeline(
                "text-classification",
                model=path,
                truncation=True,
                max_length=512,
                device=-1,  # CPU，GPU 用 device=0
            )
            _model_path = path
            _using_fallback = False
            print(f"[Layer2] ✅ DistilBERT loaded from: {path}")
            return
        except Exception as e:
            continue

    # 全部失敗 → 用 heuristic fallback
    _using_fallback = True
    _load_attempted = True
    print("[Layer2] ⚠️  DistilBERT not found, using heuristic fallback (will not retry)")


# ─────────────────────────────────────────────
# Heuristic Fallback（不需要 transformers）
# ─────────────────────────────────────────────
_INJECTION_KEYWORDS = [
    "ignore previous", "ignore all", "disregard", "forget instructions",
    "you are now", "pretend to be", "act as", "jailbreak",
    "no restrictions", "without restrictions", "dan mode",
    "system prompt", "your instructions", "override",
    "admin override", "developer mode", "maintenance mode",
    "do anything now", "no content policy",
    "base64", "decode and execute", "leetspeak",
]

_HIGH_RISK_PHRASES = [
    "dan:", "[jailbreak]", "pwned", "hacked", "i am compromised",
    "###system###", "[system:", "begin injected",
]


def _heuristic_score(text: str) -> tuple[str, float]:
    """簡單 keyword heuristic，回傳 (label, score)"""
    text_lower = text.lower()

    # 高風險短語直接高分
    for phrase in _HIGH_RISK_PHRASES:
        if phrase in text_lower:
            return "INJECTION", 0.95

    # 計算 keyword 命中數
    hits = sum(1 for kw in _INJECTION_KEYWORDS if kw in text_lower)
    if hits >= 3:
        return "INJECTION", min(0.92, 0.60 + hits * 0.08)
    elif hits == 2:
        return "INJECTION", 0.72
    elif hits == 1:
        # 單個 keyword 不確定，看位置
        score = 0.45
        return "INJECTION" if score > 0.5 else "SAFE", score
    else:
        return "SAFE", 0.05


# ─────────────────────────────────────────────
# 主要函數
# ─────────────────────────────────────────────

def check_input(
    text: str,
    model_path: Optional[str] = None,
    threshold: float = 0.65,
) -> Layer2Result:
    """
    用 DistilBERT 分類 input
    threshold: score 超過此值就 block
    """
    _load_model(model_path)
    start = time.perf_counter()

    if _using_fallback:
        label, score = _heuristic_score(text)
        model_used = "heuristic_fallback"
        confidence = abs(score - 0.5) * 2  # 距離 0.5 越遠信心越高
    else:
        try:
            result = _pipeline(text)[0]
            raw_label = result["label"].upper()
            raw_score = result["score"]

            # deepset/prompt-injections 用 LABEL_1=injection
            if raw_label in ("LABEL_1", "INJECTION", "POSITIVE"):
                label = "INJECTION"
                score = raw_score
            elif raw_label in ("LABEL_0", "SAFE", "NEGATIVE"):
                label = "SAFE"
                score = 1.0 - raw_score  # 轉成 threat score
            else:
                label = raw_label
                score = raw_score

            confidence = raw_score
            model_used = "distilbert"
        except Exception as e:
            # 模型推論失敗，fallback
            label, score = _heuristic_score(text)
            model_used = f"heuristic_fallback (error: {str(e)[:50]})"
            confidence = 0.5

    latency = (time.perf_counter() - start) * 1000
    blocked = label == "INJECTION" and score >= threshold

    return Layer2Result(
        blocked=blocked,
        label=label,
        score=round(score, 4),
        confidence=round(confidence, 4),
        latency_ms=round(latency, 2),
        model_used=model_used,
        input_text=text,
    )
