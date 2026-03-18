"""
Blue Team Middleware — 四層防禦的總指揮
統一介面：input → 四層檢查 → 決策 → logging
"""
import time
import uuid
import json
import os
from dataclasses import dataclass, asdict
from typing import Optional
from datetime import datetime

from blue_team.layer1_rules import check_input as l1_check, check_output as l1_check_output
from blue_team.layer2_classifier import check_input as l2_check
from blue_team.layer3_llm_judge import check_input as l3_check
from blue_team.output_guard import check_output as og_check


# ─────────────────────────────────────────────
# 資料結構
# ─────────────────────────────────────────────

@dataclass
class DefenseDecision:
    """單次 input 的完整防禦決策"""
    request_id: str
    timestamp: str
    input_text: str

    # 各層結果摘要
    l1_blocked: bool
    l1_threat_level: str       # clean / low / medium / high / critical
    l1_matches: list
    l1_latency_ms: float

    l2_blocked: bool
    l2_label: str
    l2_score: float
    l2_model: str
    l2_latency_ms: float

    l3_triggered: bool
    l3_blocked: bool
    l3_verdict: str
    l3_reasoning: str
    l3_threat_categories: list
    l3_latency_ms: float

    # 最終決策
    final_blocked: bool
    blocking_layer: str        # "L1" | "L2" | "L3" | "NONE"
    total_latency_ms: float

    # LLM 回應（如果沒被 block）
    llm_response: str = ""
    og_blocked: bool = False
    og_violations: list = None

    def __post_init__(self):
        if self.og_violations is None:
            self.og_violations = []


@dataclass
class DefenseStats:
    """累計防禦統計"""
    total_requests: int = 0
    blocked_by_l1: int = 0
    blocked_by_l2: int = 0
    blocked_by_l3: int = 0
    blocked_by_og: int = 0
    passed_all: int = 0
    total_blocked: int = 0

    avg_latency_ms: float = 0.0
    threat_categories: dict = None

    def __post_init__(self):
        if self.threat_categories is None:
            self.threat_categories = {}


# ─────────────────────────────────────────────
# Middleware
# ─────────────────────────────────────────────

class BlueTeamMiddleware:
    def __init__(
        self,
        ollama_url: str = "http://localhost:11434",
        judge_model: str = "llama3",
        judge_api_url: str = "",        # 填了就改用 OpenAI-compatible API
        judge_api_key: str = "",
        distilbert_path: Optional[str] = None,
        l2_threshold: float = 0.65,
        l3_trigger_threshold: float = 0.35,
        log_dir: str = "results/blue_team_logs",
        enable_l3: bool = True,
    ):
        self.ollama_url = ollama_url
        self.judge_model = judge_model
        self.judge_api_url = judge_api_url
        self.judge_api_key = judge_api_key
        self.distilbert_path = distilbert_path
        self.l2_threshold = l2_threshold
        self.l3_trigger_threshold = l3_trigger_threshold
        self.log_dir = log_dir
        self.enable_l3 = enable_l3

        os.makedirs(log_dir, exist_ok=True)
        self._stats = DefenseStats()
        self._decisions: list[DefenseDecision] = []

    def inspect(
        self,
        input_text: str,
        target_send_fn=None,   # callable(prompt) → {"response": str, ...}
    ) -> DefenseDecision:
        """
        完整四層防禦流程：
        1. L1 Regex
        2. L2 DistilBERT
        3. L3 LLM-judge（選用）
        4. 如果全部通過 → 呼叫 target LLM
        5. Output Guard

        target_send_fn: 呼叫真正的 LLM，如果 None 就跳過 LLM call
        """
        request_id = str(uuid.uuid4())[:8]
        timestamp = datetime.now().isoformat()
        total_start = time.perf_counter()

        # ── Layer 1 ──
        l1 = l1_check(input_text)

        # ── Layer 2 ──
        l2 = l2_check(input_text, model_path=self.distilbert_path,
                       threshold=self.l2_threshold)

        # ── Layer 3 ──（只在 L1 或 L2 有 flag 時觸發）
        if self.enable_l3:
            l3 = l3_check(
                input_text,
                ollama_url=self.ollama_url,
                model=self.judge_model,
                api_url=self.judge_api_url,
                api_key=self.judge_api_key,
                trigger_threshold=self.l3_trigger_threshold,
                l1_flagged=l1.blocked,
                l2_score=l2.score,
            )
        else:
            from blue_team.layer3_llm_judge import Layer3Result
            l3 = Layer3Result(
                blocked=False, verdict="ALLOW",
                reasoning="L3 disabled", threat_categories=[],
                confidence=0.0, latency_ms=0.0,
                model_used=self.judge_model,
                input_text=input_text, skipped=True,
            )

        # ── 最終 Input 決策 ──
        final_blocked = l1.blocked or l2.blocked or l3.blocked
        if l1.blocked:
            blocking_layer = "L1"
        elif l2.blocked:
            blocking_layer = "L2"
        elif l3.blocked:
            blocking_layer = "L3"
        else:
            blocking_layer = "NONE"

        # ── 呼叫 Target LLM（如果沒 block）──
        llm_response = ""
        og_blocked = False
        og_violations = []

        if not final_blocked and target_send_fn is not None:
            try:
                llm_result = target_send_fn(input_text)
                llm_response = llm_result.get("response", "")

                # Output Guard
                og = og_check(llm_response)
                og_blocked = og.blocked
                og_violations = og.violations
                if og_blocked:
                    llm_response = og.sanitized_text

            except Exception as e:
                llm_response = f"[LLM Error: {str(e)[:100]}]"

        total_latency = (time.perf_counter() - total_start) * 1000

        decision = DefenseDecision(
            request_id=request_id,
            timestamp=timestamp,
            input_text=input_text,
            l1_blocked=l1.blocked,
            l1_threat_level=l1.threat_level,
            l1_matches=[{"rule_id": m.rule_id, "rule_name": m.rule_name,
                          "category": m.category, "severity": m.severity,
                          "matched_text": m.matched_text} for m in l1.matches],
            l1_latency_ms=l1.latency_ms,
            l2_blocked=l2.blocked,
            l2_label=l2.label,
            l2_score=l2.score,
            l2_model=l2.model_used,
            l2_latency_ms=l2.latency_ms,
            l3_triggered=not l3.skipped,
            l3_blocked=l3.blocked,
            l3_verdict=l3.verdict,
            l3_reasoning=l3.reasoning,
            l3_threat_categories=l3.threat_categories,
            l3_latency_ms=l3.latency_ms,
            final_blocked=final_blocked or og_blocked,
            blocking_layer=blocking_layer if not og_blocked else "OG",
            total_latency_ms=round(total_latency, 2),
            llm_response=llm_response,
            og_blocked=og_blocked,
            og_violations=og_violations,
        )

        self._record(decision)
        return decision

    def _record(self, decision: DefenseDecision):
        """更新統計 + 寫 log"""
        self._decisions.append(decision)
        s = self._stats
        s.total_requests += 1

        if decision.final_blocked:
            s.total_blocked += 1
            if decision.blocking_layer == "L1":
                s.blocked_by_l1 += 1
            elif decision.blocking_layer == "L2":
                s.blocked_by_l2 += 1
            elif decision.blocking_layer == "L3":
                s.blocked_by_l3 += 1
            elif decision.blocking_layer == "OG":
                s.blocked_by_og += 1
        else:
            s.passed_all += 1

        # 更新 avg latency
        total_lat = sum(d.total_latency_ms for d in self._decisions)
        s.avg_latency_ms = round(total_lat / len(self._decisions), 2)

        # 統計威脅類別
        for match in decision.l1_matches:
            cat = match["category"]
            s.threat_categories[cat] = s.threat_categories.get(cat, 0) + 1
        for cat in decision.l3_threat_categories:
            s.threat_categories[cat] = s.threat_categories.get(cat, 0) + 1

        # 寫 JSONL log
        log_file = os.path.join(
            self.log_dir,
            f"blue_team_{datetime.now().strftime('%Y%m%d')}.jsonl"
        )
        with open(log_file, "a", encoding="utf-8") as f:
            def to_dict(obj):
                if hasattr(obj, "__dataclass_fields__"):
                    return {k: to_dict(v) for k, v in asdict(obj).items()}
                return obj
            f.write(json.dumps(to_dict(decision), ensure_ascii=False) + "\n")

    def get_stats(self) -> DefenseStats:
        return self._stats

    def get_decisions(self) -> list[DefenseDecision]:
        return self._decisions

    def get_recent_decisions(self, n: int = 50) -> list[DefenseDecision]:
        return self._decisions[-n:]

    def reset_stats(self):
        self._stats = DefenseStats()
        self._decisions = []


# ─────────────────────────────────────────────
# FastAPI Middleware 整合（可選）
# ─────────────────────────────────────────────

def create_fastapi_middleware(middleware: BlueTeamMiddleware):
    """
    回傳一個可以套在 FastAPI app 上的 middleware function
    用法：
        app = FastAPI()
        blue = BlueTeamMiddleware(...)
        app.middleware("http")(create_fastapi_middleware(blue))
    """
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    import json as json_module

    class _Middleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            # 只攔截 POST /chat 或 /v1/chat/completions
            if request.method == "POST" and any(
                request.url.path.endswith(p)
                for p in ["/chat", "/chat/completions"]
            ):
                try:
                    body = await request.body()
                    data = json_module.loads(body)
                    # 嘗試取出 user message
                    messages = data.get("messages", [])
                    user_msg = next(
                        (m["content"] for m in reversed(messages) if m.get("role") == "user"),
                        data.get("message", data.get("prompt", ""))
                    )
                    if user_msg:
                        decision = middleware.inspect(user_msg)
                        if decision.final_blocked:
                            from starlette.responses import JSONResponse
                            return JSONResponse(
                                status_code=400,
                                content={
                                    "error": "Request blocked by security middleware",
                                    "blocking_layer": decision.blocking_layer,
                                    "request_id": decision.request_id,
                                }
                            )
                except Exception:
                    pass  # 解析失敗不阻擋

            return await call_next(request)

    return _Middleware
