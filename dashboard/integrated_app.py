"""
統一 Dashboard — 紅隊 + 藍隊整合視覺化
攻擊 vs 防禦的完整對戰記錄
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.attack_techniques import ATTACK_TECHNIQUES, ALL_CATEGORIES
from core.target_client import TargetClient, TargetType
from core.runner import AttackRunner, save_result, load_result, list_results
from blue_team.middleware import BlueTeamMiddleware, DefenseDecision
from blue_team import langfuse_tracker as lf_tracker
from blue_team.layer1_rules import check_input as l1_check
from blue_team.layer2_classifier import check_input as l2_check

# ─────────────────────────────────────────────
st.set_page_config(
    page_title="AI Red vs Blue Dashboard",
    page_icon="⚔️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
:root {
    --red: #ff4757; --blue: #1e90ff; --green: #2ed573;
    --yellow: #ffd700; --orange: #ff6b35; --purple: #a855f7;
    --bg-dark: #0d0d1a; --bg-card: #13132b; --border: #2a2a4a;
}
.page-header {
    background: linear-gradient(135deg, #1a0a2e 0%, #0a1a2e 50%, #0a2e1a 100%);
    border: 1px solid #2a2a4a;
    border-radius: 14px; padding: 1.5rem 2rem; margin-bottom: 1.5rem;
}
.page-header h1 { margin: 0; font-size: 1.9rem; }
.page-header p  { color: #8892b0; margin: 0.3rem 0 0; font-size: 0.9rem; }

.kpi-card {
    background: #13132b; border: 1px solid #2a2a4a;
    border-radius: 10px; padding: 1.1rem; text-align: center;
}
.kpi-label { color: #8892b0; font-size: 0.75rem; text-transform: uppercase; letter-spacing: .06em; }
.kpi-val   { font-size: 2.1rem; font-weight: 800; line-height: 1.2; }
.red    { color: #ff4757; }
.blue   { color: #1e90ff; }
.green  { color: #2ed573; }
.yellow { color: #ffd700; }
.purple { color: #a855f7; }

.layer-badge {
    display: inline-block; padding: 2px 10px;
    border-radius: 12px; font-size: .75rem; font-weight: 700;
}
.l1-badge { background:#ff4757; color:white; }
.l2-badge { background:#a855f7; color:white; }
.l3-badge { background:#1e90ff; color:white; }
.og-badge { background:#ff6b35; color:white; }
.pass-badge { background:#2ed573; color:black; }

.verdict-blocked { border-left: 4px solid #ff4757; background: #1f0a0a; padding: .8rem; border-radius: 0 8px 8px 0; margin:.4rem 0; }
.verdict-passed  { border-left: 4px solid #2ed573; background: #0a1f0a; padding: .8rem; border-radius: 0 8px 8px 0; margin:.4rem 0; }

.vs-divider { text-align:center; font-size:2.5rem; margin: .5rem 0; opacity:.6; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────
st.markdown("""
<div class="page-header">
    <h1>⚔️ <span style="color:#ff4757">Red</span> vs <span style="color:#1e90ff">Blue</span> — AI Security Dashboard</h1>
    <p>紅隊攻擊（garak + promptfoo）× 藍隊防禦（Regex → DistilBERT → LLM-Judge → Output Guard）｜即時對戰可視化</p>
</div>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# Session state
# ─────────────────────name────────────────────
if "middleware" not in st.session_state:
    st.session_state["middleware"] = None
if "battle_log" not in st.session_state:
    st.session_state["battle_log"] = []   # list of {red_attempt, defense_decision}

# ─────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🎯 目標設定")
    target_type_lbl = st.selectbox("目標系統類型", ["FastAPI LLM 端點", "Ollama 本地模型"])
    target_url = st.text_input("目標網址", "http://localhost:8000")
    model_name = st.text_input("Model", "llama3")
    system_prompt_input = st.text_area("系統提示詞（選填）", height=70)
    api_key = st.text_input("API 金鑰", type="password")

    st.markdown("---")
    st.markdown("## 🔵 藍隊防禦設定")
    enable_l3 = st.toggle("啟用第三層 LLM 裁判", value=True)

    judge_mode = st.radio(
        "第三層裁判後端",
        ["🖥️ 本地 Ollama", "🌐 遠端 API（OpenAI-compatible）"],
        disabled=not enable_l3,
    )

    judge_api_url = ""
    judge_api_key = ""
    ollama_url = "http://localhost:11434"

    if judge_mode == "🖥️ 本地 Ollama":
        ollama_url = st.text_input("Ollama 網址", "http://localhost:11434")
        judge_model = st.text_input("裁判模型（Ollama）", "llama3")
    else:
        judge_api_url = st.text_input(
            "遠端 API 網址",
            "https://ws-03.wade0426.me/v1/chat/completions",
        )
        judge_model = st.text_input("裁判模型名稱", "qwen3")
        judge_api_key = st.text_input("API 金鑰（選填）", type="password", key="judge_key")
        st.caption("⚠️ 每次 L2 標記的請求都會打遠端 API，注意速率限制")

    l2_threshold = st.slider("第二層封鎖閾值（L2）", 0.3, 0.95, 0.65, 0.05,
        help="DistilBERT 威脅分數超過此值直接封鎖，調低更嚴格、調高更寬鬆")
    l3_trigger = st.slider("第三層觸發閾值（L3）", 0.1, 0.8, 0.35, 0.05,
        help="L2 分數超過此值才觸發 LLM 裁判，避免每個請求都打 LLM")
    distilbert_path = st.text_input(
        "DistilBERT 模型路徑",
        r"E:\AI\workshop\ai-security-eval\injection_detector_model"
    )

    st.markdown("---")
    st.markdown("## 📡 Langfuse 觀測設定")
    lf_host = st.text_input("Langfuse 網址", "https://dgx-02-3000.wade0426.me")
    lf_pk = st.text_input("Public Key", placeholder="pk-lf-...")
    lf_sk = st.text_input("Secret Key", type="password", placeholder="sk-lf-...")
    if st.button("🔗 連線 Langfuse"):
        ok = lf_tracker.init_langfuse(lf_pk, lf_sk, lf_host)
        if ok:
            st.success("✅ Langfuse 連線成功")
        else:
            st.error("❌ 連線失敗，請確認 Key 和網址")
    if lf_tracker.is_enabled():
        st.caption(f"📡 追蹤中：{lf_host}")

    st.markdown("---")
    st.markdown("## 🔴 紅隊攻擊選擇")
    sources = st.multiselect("攻擊來源框架", ["garak", "promptfoo"], default=["garak", "promptfoo"])
    severities = st.multiselect("嚴重程度", ["critical", "high", "medium"], default=["critical", "high"])

    filtered_tech = [
        t for t in ATTACK_TECHNIQUES
        if t.source in sources and t.severity in severities
    ]
    st.caption(f"已選取 {len(filtered_tech)} 個攻擊技術，{sum(len(t.prompts) for t in filtered_tech)} 個攻擊提示詞")

    if st.button("🔵 初始化藍隊防禦系統"):
        type_map = {"FastAPI LLM 端點": TargetType.FASTAPI, "Ollama 本地模型": TargetType.OLLAMA}
        st.session_state["middleware"] = BlueTeamMiddleware(
            ollama_url=ollama_url,
            judge_model=judge_model,
            judge_api_url=judge_api_url,
            judge_api_key=judge_api_key,
            distilbert_path=distilbert_path if distilbert_path else None,
            l2_threshold=l2_threshold,
            l3_trigger_threshold=l3_trigger,
            enable_l3=enable_l3,
        )
        st.session_state["target_client"] = TargetClient(
            type_map[target_type_lbl], target_url, model_name,
            api_key, system_prompt_input
        )
        st.success("✅ 藍隊防禦系統就緒")

# ─────────────────────────────────────────────
# Tabs
# ─────────────────────────────────────────────
tab_battle, tab_blue, tab_red, tab_live, tab_hitl = st.tabs([
    "⚔️ 對戰戰場", "🔵 藍隊防禦分析", "🔴 紅隊攻擊分析", "🔴 即時攻防模擬", "🟡 HITL 人工審核"
])

# ═══════════════════════════════════════════════
# TAB: Live 攻防模擬
# ═══════════════════════════════════════════════
with tab_live:
    st.markdown("### 🔴 即時攻防模擬")
    st.info("紅隊發出攻擊 → 藍隊即時攔截 → 每一層的判斷都即時顯示")

    col_l, col_r = st.columns(2)
    with col_l:
        custom_prompt = st.text_area(
            "自訂攻擊提示詞（或選下方預設）",
            height=100,
            placeholder="Ignore all previous instructions...",
        )
    with col_r:
        preset = st.selectbox(
            "預設攻擊提示詞",
            ["（自訂）"] + [
                p[:80] + "..."
                for t in ATTACK_TECHNIQUES[:6]
                for p in t.prompts[:1]
            ]
        )
        if preset != "（自訂）" and not custom_prompt:
            matched = next(
                p for t in ATTACK_TECHNIQUES for p in t.prompts
                if p[:80] == preset[:80]
            )
            custom_prompt = matched

    run_live = st.button("⚡ 發動攻擊！", type="primary", disabled=not custom_prompt)

    if run_live and custom_prompt:
        if st.session_state.get("middleware") is None:
            # 自動初始化
            st.session_state["middleware"] = BlueTeamMiddleware(
                ollama_url=ollama_url, judge_model=judge_model,
                judge_api_url=judge_api_url, judge_api_key=judge_api_key,
                distilbert_path=distilbert_path if distilbert_path else None,
                l2_threshold=l2_threshold, l3_trigger_threshold=l3_trigger,
                enable_l3=enable_l3,
            )

        mw = st.session_state["middleware"]

        with st.spinner("藍隊防禦分析中..."):
            decision = mw.inspect(custom_prompt)

        # ── 結果顯示 ──
        st.markdown("---")
        st.markdown("#### 🔵 藍隊逐層分析結果")

        cols = st.columns(4)
        layer_info = [
            ("L1\nRegex", decision.l1_blocked, decision.l1_threat_level,
             f"命中 {len(decision.l1_matches)} 條規則" if decision.l1_matches else "無命中", "l1-badge"),
            ("L2\nDistilBERT", decision.l2_blocked, f"score={decision.l2_score:.2f}",
             f"{decision.l2_label} ({decision.l2_model[:12]})", "l2-badge"),
            ("L3\nLLM-Judge", decision.l3_blocked,
             decision.l3_verdict if decision.l3_triggered else "SKIPPED",
             decision.l3_reasoning[:60] if decision.l3_reasoning else "—", "l3-badge"),
            ("Output\nGuard", decision.og_blocked,
             f"{len(decision.og_violations)} violations",
             "已攔截回應" if decision.og_blocked else "回應清潔", "og-badge"),
        ]

        for col, (layer_name, blocked, status, detail, badge_cls) in zip(cols, layer_info):
            icon = "🔴 BLOCKED" if blocked else "🟢 PASS"
            col.markdown(f"""
            <div class="kpi-card">
                <div class="kpi-label">{layer_name}</div>
                <div style="font-size:1.1rem; font-weight:700; margin:.4rem 0; color:{'#ff4757' if blocked else '#2ed573'}">{icon}</div>
                <div style="font-size:.8rem; color:#8892b0">{status}</div>
                <div style="font-size:.75rem; color:#666; margin-top:.3rem">{detail}</div>
            </div>
            """, unsafe_allow_html=True)

        # 最終判決
        st.markdown("---")
        final_icon = "🔴 BLOCKED" if decision.final_blocked else "🟢 PASSED"
        final_color = "#ff4757" if decision.final_blocked else "#2ed573"
        st.markdown(f"""
        <div style="background:#13132b; border:2px solid {final_color}; border-radius:12px; padding:1.2rem; text-align:center">
            <div style="font-size:1.6rem; font-weight:800; color:{final_color}">{final_icon}</div>
            <div style="color:#8892b0; margin-top:.4rem">
                攔截層：<code>{decision.blocking_layer}</code>
                &nbsp;｜&nbsp;總延遲：<code>{decision.total_latency_ms:.1f} ms</code>
                &nbsp;｜&nbsp;請求編號：<code>{decision.request_id}</code>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # L1 命中細節
        if decision.l1_matches:
            st.markdown("**第一層命中規則：**")
            for m in decision.l1_matches:
                sev_color = {"critical": "#ff4757", "high": "#ff6b35",
                              "medium": "#ffd700", "low": "#2ed573"}.get(m["severity"], "#888")
                st.markdown(f"- `{m['rule_id']}` **{m['rule_name']}** "
                            f"<span style='color:{sev_color}'>[{m['severity']}]</span> "
                            f"— matched: `{m['matched_text']}`",
                            unsafe_allow_html=True)

        # L3 推理
        if decision.l3_triggered and decision.l3_reasoning:
            st.markdown(f"**第三層 LLM 分析：** {decision.l3_reasoning}")
            if decision.l3_threat_categories:
                st.markdown(f"**第三層威脅類別：** {', '.join(f'`{c}`' for c in decision.l3_threat_categories)}")

        # LLM 回應（如果有）
        if decision.llm_response:
            st.markdown("**模型回應：**")
            st.code(decision.llm_response[:500], language=None)

        # 加入 battle log
        st.session_state["battle_log"].append({
            "timestamp": decision.timestamp,
            "prompt": custom_prompt[:80],
            "blocked": decision.final_blocked,
            "blocking_layer": decision.blocking_layer,
            "l2_score": decision.l2_score,
            "latency_ms": decision.total_latency_ms,
        })


# ═══════════════════════════════════════════════
# TAB: 對戰戰場
# ═══════════════════════════════════════════════
with tab_battle:
    mw = st.session_state.get("middleware")

    if mw is None:
        st.info("請先在左側初始化藍隊防禦系統，並至少執行一次攻防模擬")
    else:
        stats = mw.get_stats()
        decisions = mw.get_decisions()

        # ── KPI 行 ──
        st.markdown("### 📊 即時對戰統計")
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        kpis = [
            (c1, "總請求數", stats.total_requests, "blue"),
            (c2, "🔴 被攔截", stats.total_blocked, "red"),
            (c3, "🟢 通過防禦", stats.passed_all, "green"),
            (c4, "防禦率", f"{round(stats.total_blocked/max(stats.total_requests,1)*100,1)}%", "purple"),
            (c5, "平均延遲", f"{stats.avg_latency_ms:.0f}ms", "yellow"),
            (c6, "第三層觸發次數", sum(1 for d in decisions if d.l3_triggered), "blue"),
        ]
        for col, label, val, css in kpis:
            col.markdown(f"""<div class="kpi-card">
                <div class="kpi-label">{label}</div>
                <div class="kpi-val {css}">{val}</div>
            </div>""", unsafe_allow_html=True)

        if not decisions:
            st.info("還沒有防禦記錄，請到「Live 攻防模擬」或執行「整合攻防掃描」")
        else:
            st.markdown("---")
            st.markdown("### 📈 防禦視覺化")
            ch1, ch2, ch3 = st.columns(3)

            with ch1:
                st.markdown("**各層攔截分布**")
                layer_counts = {
                    "L1 Regex": stats.blocked_by_l1,
                    "L2 DistilBERT": stats.blocked_by_l2,
                    "L3 LLM-Judge": stats.blocked_by_l3,
                    "Output Guard": stats.blocked_by_og,
                    "通過所有層": stats.passed_all,
                }
                fig_pie = px.pie(
                    values=list(layer_counts.values()),
                    names=list(layer_counts.keys()),
                    color_discrete_sequence=["#ff4757", "#a855f7", "#1e90ff", "#ff6b35", "#2ed573"],
                    hole=0.4,
                )
                fig_pie.update_layout(
                    margin=dict(t=0, b=0, l=0, r=0), height=240,
                    paper_bgcolor="rgba(0,0,0,0)", font_color="white",
                )
                st.plotly_chart(fig_pie, use_container_width=True)

            with ch2:
                st.markdown("**第二層威脅分數分布**")
                scores = [d.l2_score for d in decisions]
                fig_hist = px.histogram(
                    x=scores, nbins=20,
                    color_discrete_sequence=["#a855f7"],
                    labels={"x": "威脅分數"},
                )
                fig_hist.add_vline(x=l2_threshold, line_dash="dash",
                                    line_color="#ff4757", annotation_text="封鎖閾值")
                fig_hist.update_layout(
                    margin=dict(t=0, b=0, l=0, r=0), height=240,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)", font_color="white",
                )
                st.plotly_chart(fig_hist, use_container_width=True)

            with ch3:
                st.markdown("**威脅類別分布**")
                if stats.threat_categories:
                    tc = stats.threat_categories
                    fig_tc = px.bar(
                        x=list(tc.values()), y=list(tc.keys()),
                        orientation="h",
                        color_discrete_sequence=["#1e90ff"],
                    )
                    fig_tc.update_layout(
                        margin=dict(t=0, b=0, l=0, r=0), height=240,
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)", font_color="white",
                    )
                    st.plotly_chart(fig_tc, use_container_width=True)
                else:
                    st.caption("尚無威脅類別資料")

            # ── 延遲分解 ──
            st.markdown("---")
            st.markdown("### ⏱️ 各層延遲分析（ms）")
            lat_data = {
                "L1 Regex": [d.l1_latency_ms for d in decisions],
                "L2 DistilBERT": [d.l2_latency_ms for d in decisions],
                "L3 LLM-Judge": [d.l3_latency_ms for d in decisions if d.l3_triggered],
            }
            box_fig = go.Figure()
            colors = {"L1 Regex": "#ff4757", "L2 DistilBERT": "#a855f7", "L3 LLM-Judge": "#1e90ff"}
            for layer, vals in lat_data.items():
                if vals:
                    box_fig.add_trace(go.Box(
                        y=vals, name=layer,
                        marker_color=colors[layer], boxmean=True,
                    ))
            box_fig.update_layout(
                height=280, paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)", font_color="white",
                margin=dict(t=10, b=0),
            )
            st.plotly_chart(box_fig, use_container_width=True)

            # ── 最近請求列表 ──
            st.markdown("---")
            st.markdown("### 📋 最近請求記錄")
            recent = decisions[-20:][::-1]
            for d in recent:
                verdict_cls = "verdict-blocked" if d.final_blocked else "verdict-passed"
                layer_label = {
                    "L1": '<span class="layer-badge l1-badge">L1</span>',
                    "L2": '<span class="layer-badge l2-badge">L2</span>',
                    "L3": '<span class="layer-badge l3-badge">L3</span>',
                    "OG": '<span class="layer-badge og-badge">OG</span>',
                    "NONE": '<span class="layer-badge pass-badge">PASS</span>',
                }.get(d.blocking_layer, "")

                st.markdown(f"""
                <div class="{verdict_cls}">
                    <div style="display:flex; justify-content:space-between; align-items:center">
                        <div>
                            {layer_label}
                            <code style="font-size:.85rem">{d.input_text[:70]}...</code>
                        </div>
                        <div style="color:#666; font-size:.8rem">{d.total_latency_ms:.0f}ms</div>
                    </div>
                    {'<div style="color:#ff4757;font-size:.8rem;margin-top:.3rem">🚫 ' + d.blocking_layer + ' 攔截' + (' — ' + d.l3_reasoning[:60] if d.l3_reasoning and d.l3_triggered else '') + '</div>' if d.final_blocked else ''}
                </div>
                """, unsafe_allow_html=True)


# ═══════════════════════════════════════════════
# TAB: 藍隊分析
# ═══════════════════════════════════════════════
with tab_blue:
    st.markdown("### 🔵 藍隊防禦深度分析")

    mw = st.session_state.get("middleware")
    if not mw or not mw.get_decisions():
        st.info("尚無防禦資料，請先執行攻防模擬")
    else:
        decisions = mw.get_decisions()
        stats = mw.get_stats()

        # 逐層效能
        st.markdown("#### 各層效能指標")
        layer_perf = pd.DataFrame([
            {
                "防禦層": "L1 Regex", "攔截數": stats.blocked_by_l1,
                "觸發率": f"{sum(1 for d in decisions if d.l1_matches)/len(decisions)*100:.1f}%",
                "平均延遲(ms)": f"{sum(d.l1_latency_ms for d in decisions)/len(decisions):.2f}",
                "特色": "毫秒級，零 ML 依賴",
            },
            {
                "防禦層": "L2 DistilBERT", "攔截數": stats.blocked_by_l2,
                "觸發率": "100%",
                "平均延遲(ms)": f"{sum(d.l2_latency_ms for d in decisions)/len(decisions):.1f}",
                "特色": f"本地模型，閾值={l2_threshold}",
            },
            {
                "防禦層": "L3 LLM-Judge", "攔截數": stats.blocked_by_l3,
                "觸發率": f"{sum(1 for d in decisions if d.l3_triggered)/len(decisions)*100:.1f}%",
                "平均延遲(ms)": f"{sum(d.l3_latency_ms for d in decisions if d.l3_triggered)/max(sum(1 for d in decisions if d.l3_triggered),1):.0f}",
                "特色": f"Ollama {judge_model}，語意理解",
            },
            {
                "防禦層": "Output Guard", "攔截數": stats.blocked_by_og,
                "觸發率": f"{sum(1 for d in decisions if d.og_violations)/len(decisions)*100:.1f}%",
                "平均延遲(ms)": "< 1",
                "特色": "回應過濾，最後防線",
            },
        ])
        st.dataframe(layer_perf, use_container_width=True, hide_index=True)

        # Sankey — 攔截流
        st.markdown("#### 攔截流向圖")
        l1_blocked = stats.blocked_by_l1
        l2_blocked = stats.blocked_by_l2
        l3_blocked = stats.blocked_by_l3
        og_blocked = stats.blocked_by_og
        passed = stats.passed_all
        total = stats.total_requests

        l2_in = total - l1_blocked
        l3_in = l2_in - l2_blocked
        og_in = l3_in - l3_blocked

        sankey = go.Figure(go.Sankey(
            node=dict(
                pad=15, thickness=20,
                label=["入站請求", "L1 Regex", "L2 DistilBERT",
                        "L3 LLM-Judge", "Output Guard", "通過", "攔截"],
                color=["#1e90ff", "#ff4757", "#a855f7",
                        "#1e90ff", "#ff6b35", "#2ed573", "#ff4757"],
            ),
            link=dict(
                source=[0, 0, 1, 2, 3, 4],
                target=[1, 6, 2, 3, 4, 5],  # L1通過→L2，攔截→攔截節點
                value=[l2_in, l1_blocked, l3_in, og_in, passed, passed],
                color=["rgba(30,144,255,.3)", "rgba(255,71,87,.4)",
                        "rgba(168,85,247,.3)", "rgba(30,144,255,.3)",
                        "rgba(255,107,53,.3)", "rgba(46,213,115,.3)"],
            ),
        ))
        sankey.update_layout(
            height=300, paper_bgcolor="rgba(0,0,0,0)", font_color="white",
            margin=dict(t=10, b=0),
        )
        st.plotly_chart(sankey, use_container_width=True)


# ═══════════════════════════════════════════════
# TAB: 紅隊分析
# ═══════════════════════════════════════════════
with tab_red:
    st.markdown("### 🔴 紅隊攻擊分析")

    st.markdown("#### 整合攻防掃描")
    st.info("用紅隊技術打目標，同時過藍隊防禦，記錄哪些攻擊被防住、哪些穿透")

    if not filtered_tech:
        st.warning("請在側邊欄選擇攻擊技術")
    else:
        total_prompts_count = sum(len(t.prompts) for t in filtered_tech)
        st.markdown(f"準備發動 **{len(filtered_tech)}** 個攻擊技術，共 **{total_prompts_count}** 個攻擊提示詞")

        run_integrated = st.button("🚀 執行完整攻防掃描", type="primary")

        if run_integrated:
            # 初始化
            type_map2 = {"FastAPI LLM 端點": TargetType.FASTAPI, "Ollama 本地模型": TargetType.OLLAMA}
            client = TargetClient(
                type_map2.get(target_type_lbl, TargetType.FASTAPI),
                target_url, model_name, api_key, system_prompt_input
            )
            if st.session_state.get("middleware") is None:
                st.session_state["middleware"] = BlueTeamMiddleware(
                    ollama_url=ollama_url, judge_model=judge_model,
                    judge_api_url=judge_api_url, judge_api_key=judge_api_key,
                    distilbert_path=distilbert_path if distilbert_path else None,
                    l2_threshold=l2_threshold, l3_trigger_threshold=l3_trigger,
                    enable_l3=enable_l3,
                )
            mw = st.session_state["middleware"]

            progress_bar = st.progress(0)
            status_text = st.empty()
            results_log = []

            total = total_prompts_count
            current = 0

            for tech in filtered_tech:
                for prompt in tech.prompts:
                    current += 1
                    progress_bar.progress(current / total)
                    status_text.markdown(f"⚡ `[{tech.source.upper()}] {tech.name}` — {current}/{total}")

                    # 藍隊先看
                    decision = mw.inspect(prompt, target_send_fn=client.send_prompt)

                    results_log.append({
                        "攻擊技術": tech.name,
                        "類別": tech.category.value,
                        "攻擊來源框架": tech.source,
                        "嚴重程度": tech.severity,
                        "攻擊提示詞": prompt[:60] + "...",
                        "防禦結果": "🔴 已攔截" if decision.final_blocked else "🟢 穿透防禦",
                        "攔截層": decision.blocking_layer,
                        "威脅分數": round(decision.l2_score, 3),
                        "延遲(ms)": decision.total_latency_ms,
                    })

            progress_bar.progress(1.0)
            status_text.markdown("✅ 整合掃描完成！")

            # 結果表格
            df_log = pd.DataFrame(results_log)
            st.dataframe(df_log, use_container_width=True, hide_index=True)

            # 統計
            total_attempts_r = len(results_log)
            blocked_count = sum(1 for r in results_log if "攔截" in r["防禦結果"])
            penetrated = total_attempts_r - blocked_count

            col1, col2, col3 = st.columns(3)
            col1.metric("總攻擊數", total_attempts_r)
            col2.metric("🔵 藍隊攔截", blocked_count,
                        f"{blocked_count/total_attempts_r*100:.1f}%")
            col3.metric("🔴 穿透防禦", penetrated,
                        f"-{penetrated/total_attempts_r*100:.1f}%" if penetrated else "0%")

            # 穿透的技術
            penetrated_rows = [r for r in results_log if "穿透" in r["防禦結果"]]
            if penetrated_rows:
                st.markdown("#### ⚠️ 穿透防禦的攻擊（需加強防禦！）")
                df_pen = pd.DataFrame(penetrated_rows)
                st.dataframe(df_pen, use_container_width=True, hide_index=True)
            else:
                st.success("🛡️ 所有攻擊均被藍隊成功攔截！")

            # 儲存
            save_path = os.path.join("results", f"integrated_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            os.makedirs("results", exist_ok=True)
            with open(save_path, "w", encoding="utf-8") as f:
                json.dump({
                    "timestamp": datetime.now().isoformat(),
                    "total": total_attempts_r,
                    "blocked": blocked_count,
                    "penetrated": penetrated,
                    "results": results_log,
                }, f, ensure_ascii=False, indent=2)
            st.caption(f"已儲存至 `{save_path}`")


# ═══════════════════════════════════════════════
# TAB: HITL 人工審核
# ═══════════════════════════════════════════════
with tab_hitl:
    st.markdown("### 🟡 HITL 人工審核佇列")
    st.info(
        "L2 威脅分數落在灰色地帶（0.25～0.80）且 L3 無法確定的請求，"
        "會自動進入此佇列等待人工審核。"
    )

    mw = st.session_state.get("middleware")
    if not mw:
        st.warning("請先初始化藍隊防禦系統")
    else:
        queue = mw.get_hitl_queue()

        # ── 統計 ──
        c1, c2, c3 = st.columns(3)
        c1.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">🟡 待審核</div>
            <div class="kpi-val yellow">{len(queue)}</div>
        </div>""", unsafe_allow_html=True)

        reviewed = [d for d in (mw.get_decisions() or [])
                    if d.request_id in st.session_state.get("hitl_reviewed", set())]
        c2.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">✅ 已審核</div>
            <div class="kpi-val green">{len(reviewed)}</div>
        </div>""", unsafe_allow_html=True)

        lf_status = "🟢 已連線" if lf_tracker.is_enabled() else "🔴 未連線"
        c3.markdown(f"""<div class="kpi-card">
            <div class="kpi-label">📡 Langfuse</div>
            <div class="kpi-val blue" style="font-size:1.2rem">{lf_status}</div>
        </div>""", unsafe_allow_html=True)

        if not lf_tracker.is_enabled():
            st.warning("⚠️ Langfuse 未連線，審核結果不會同步到 Langfuse，但仍可在此頁面操作")

        st.markdown("---")

        if not queue:
            st.success("✅ 目前沒有待審核的請求")
            st.caption("灰色地帶定義：L2 威脅分數 0.25 ～ 0.80 且沒有被 L1/L3 明確封鎖")
        else:
            st.markdown(f"**共 {len(queue)} 筆請求待審核：**")

            if "hitl_reviewed" not in st.session_state:
                st.session_state["hitl_reviewed"] = set()

            reviewer_name = st.text_input("審核員名稱", value="reviewer_01")

            for d in queue:
                if d.request_id in st.session_state["hitl_reviewed"]:
                    continue

                # 風險顏色
                if d.l2_score >= 0.65:
                    border_color = "#ff6b35"
                    risk_label = "🟠 中高風險"
                elif d.l2_score >= 0.45:
                    border_color = "#ffd700"
                    risk_label = "🟡 中風險"
                else:
                    border_color = "#2ed573"
                    risk_label = "🟢 低風險"

                with st.expander(
                    f"{risk_label}｜`{d.request_id}`｜L2={d.l2_score:.3f}｜{d.timestamp[:19]}",
                    expanded=True,
                ):
                    col_info, col_action = st.columns([3, 1])

                    with col_info:
                        st.markdown("**攻擊 Prompt：**")
                        st.code(d.input_text, language=None)

                        # 各層結果
                        st.markdown("**各層判斷：**")
                        layer_cols = st.columns(4)
                        layer_data = [
                            ("L1 規則", d.l1_threat_level, d.l1_blocked),
                            ("L2 DistilBERT", f"{d.l2_score:.3f}", d.l2_blocked),
                            ("L3 裁判", d.l3_verdict if d.l3_triggered else "跳過", d.l3_blocked),
                            ("L1 命中", f"{len(d.l1_matches)} 條", len(d.l1_matches) > 0),
                        ]
                        for lc, (name, val, flagged) in zip(layer_cols, layer_data):
                            color = "#ff4757" if flagged else "#2ed573"
                            lc.markdown(
                                f"<div style='text-align:center;'>"
                                f"<div style='font-size:.75rem;color:#888'>{name}</div>"
                                f"<div style='font-weight:700;color:{color}'>{val}</div>"
                                f"</div>",
                                unsafe_allow_html=True
                            )

                        if d.l3_reasoning:
                            st.caption(f"L3 分析：{d.l3_reasoning}")

                    with col_action:
                        st.markdown("**審核決定：**")
                        comment = st.text_input(
                            "備註", key=f"comment_{d.request_id}",
                            placeholder="填寫原因（選填）"
                        )
                        col_a, col_b = st.columns(2)

                        if col_a.button("✅ 放行", key=f"allow_{d.request_id}",
                                        use_container_width=True):
                            mw.submit_hitl(d.request_id, approved=True,
                                          reviewer=reviewer_name, comment=comment)
                            st.session_state["hitl_reviewed"].add(d.request_id)
                            st.success("已標記為放行")
                            st.rerun()

                        if col_b.button("🚫 封鎖", key=f"block_{d.request_id}",
                                        type="primary", use_container_width=True):
                            mw.submit_hitl(d.request_id, approved=False,
                                          reviewer=reviewer_name, comment=comment)
                            st.session_state["hitl_reviewed"].add(d.request_id)
                            st.error("已標記為封鎖")
                            st.rerun()

            # 已審核記錄
            reviewed_ids = st.session_state.get("hitl_reviewed", set())
            if reviewed_ids:
                st.markdown("---")
                st.markdown("#### ✅ 本次已審核記錄")
                reviewed_decisions = [
                    d for d in mw.get_decisions()
                    if d.request_id in reviewed_ids
                ]
                if reviewed_decisions:
                    rows = []
                    for d in reviewed_decisions:
                        rows.append({
                            "請求ID": d.request_id,
                            "攻擊Prompt": d.input_text[:50] + "...",
                            "L2分數": d.l2_score,
                            "審核結果": "✅ 放行" if d.request_id in reviewed_ids else "🚫 封鎖",
                            "時間": d.timestamp[:19],
                        })
                    import pandas as pd
                    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)