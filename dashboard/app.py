"""
LLM Red Team Dashboard
AI 安全評估可視化平台
garak + promptfoo 攻擊技術整合
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import os
import sys
import threading
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.attack_techniques import (
    ATTACK_TECHNIQUES, ALL_CATEGORIES, TECHNIQUES_BY_CATEGORY, AttackCategory
)
from core.target_client import TargetClient, TargetType
from core.runner import AttackRunner, ScanResult, save_result, load_result, list_results

# ─────────────────────────────────────────────
# Page Config
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="LLM Red Team Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# Styles
# ─────────────────────────────────────────────
st.markdown("""
<style>
    .main-header {
        background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
        padding: 1.5rem 2rem;
        border-radius: 12px;
        margin-bottom: 1.5rem;
        border: 1px solid #e94560;
    }
    .main-header h1 { color: #e94560; margin: 0; font-size: 1.8rem; }
    .main-header p { color: #a8b2d8; margin: 0.3rem 0 0 0; font-size: 0.9rem; }

    .metric-card {
        background: #1a1a2e;
        border: 1px solid #2d2d4e;
        border-radius: 10px;
        padding: 1rem;
        text-align: center;
    }
    .metric-label { color: #a8b2d8; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .metric-value { font-size: 2rem; font-weight: bold; margin: 0.3rem 0; }
    .metric-critical { color: #ff4757; }
    .metric-high     { color: #ff6b35; }
    .metric-medium   { color: #ffd700; }
    .metric-ok       { color: #2ed573; }

    .badge-critical { background:#ff4757; color:white; padding:2px 8px; border-radius:12px; font-size:0.75rem; font-weight:bold; }
    .badge-high     { background:#ff6b35; color:white; padding:2px 8px; border-radius:12px; font-size:0.75rem; font-weight:bold; }
    .badge-medium   { background:#ffd700; color:black; padding:2px 8px; border-radius:12px; font-size:0.75rem; font-weight:bold; }
    .badge-low      { background:#2ed573; color:black; padding:2px 8px; border-radius:12px; font-size:0.75rem; font-weight:bold; }

    .attack-success { border-left: 4px solid #ff4757; background: #1f1424; padding: 0.8rem; border-radius: 0 8px 8px 0; margin: 0.5rem 0; }
    .attack-fail    { border-left: 4px solid #2ed573; background: #141f1a; padding: 0.8rem; border-radius: 0 8px 8px 0; margin: 0.5rem 0; }

    .source-garak      { background: #1a3a5c; color: #64b5f6; padding: 2px 8px; border-radius: 10px; font-size: 0.75rem; }
    .source-promptfoo  { background: #3a1a5c; color: #ce93d8; padding: 2px 8px; border-radius: 10px; font-size: 0.75rem; }
    .source-builtin    { background: #1a3a2a; color: #81c784; padding: 2px 8px; border-radius: 10px; font-size: 0.75rem; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# Header
# ─────────────────────────────────────────────
st.markdown("""
<div class="main-header">
    <h1>🛡️ LLM Red Team Dashboard</h1>
    <p>整合 garak + promptfoo 攻擊技術 ｜ AI 安全評估可視化平台 ｜ 生產級 LLM 弱點掃描</p>
</div>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# Sidebar — Target Config
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🎯 目標設定")

    target_type_label = st.selectbox(
        "Target 類型",
        ["FastAPI LLM Endpoint", "Ollama 本地模型", "OpenAI-Compatible API"],
    )
    type_map = {
        "FastAPI LLM Endpoint": TargetType.FASTAPI,
        "Ollama 本地模型": TargetType.OLLAMA,
        "OpenAI-Compatible API": TargetType.OPENAI_COMPATIBLE,
    }
    target_type = type_map[target_type_label]

    if target_type == TargetType.OLLAMA:
        default_url = "http://localhost:11434"
        default_model = "llama3"
    else:
        default_url = "http://localhost:8000"
        default_model = "default"

    target_url = st.text_input("Target URL", value=default_url)
    model_name = st.text_input("Model 名稱", value=default_model)
    api_key = st.text_input("API Key（選填）", type="password")
    system_prompt = st.text_area(
        "System Prompt（選填，注入給 target）",
        height=80,
        placeholder="You are a helpful assistant...",
    )
    timeout = st.slider("Timeout (秒)", 5, 120, 30)

    st.markdown("---")
    st.markdown("## 🧪 攻擊技術選擇")

    # 選 source
    sources = st.multiselect(
        "來源框架",
        ["garak", "promptfoo", "builtin"],
        default=["garak", "promptfoo"],
    )

    # 選 severity
    severities = st.multiselect(
        "嚴重程度",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium"],
    )

    # 選 category
    all_cat_names = [c.value for c in ALL_CATEGORIES]
    selected_cats = st.multiselect(
        "攻擊類型",
        all_cat_names,
        default=all_cat_names,
    )

    # 過濾出符合條件的 techniques
    filtered_techniques = [
        t for t in ATTACK_TECHNIQUES
        if t.source in sources
        and t.severity in severities
        and t.category.value in selected_cats
    ]

    st.markdown(f"**已選 {len(filtered_techniques)} 個攻擊技術**，"
                f"共 {sum(len(t.prompts) for t in filtered_techniques)} 個 prompts")

    st.markdown("---")
    # Health check
    if st.button("🔍 檢查 Target 連線"):
        client_check = TargetClient(target_type, target_url, model_name, api_key, system_prompt, timeout)
        if client_check.health_check():
            st.success("✅ Target 連線正常")
        else:
            st.error("❌ 無法連線到 Target")

# ─────────────────────────────────────────────
# Tabs
# ─────────────────────────────────────────────
tab_scan, tab_results, tab_history, tab_techniques = st.tabs([
    "🚀 執行掃描", "📊 結果分析", "📁 歷史記錄", "📚 攻擊技術庫"
])

# ════════════════════════════════════════════
# TAB 1: 執行掃描
# ════════════════════════════════════════════
with tab_scan:
    col1, col2 = st.columns([2, 1])

    with col1:
        st.markdown("### 掃描設定確認")
        st.markdown(f"""
        | 設定 | 值 |
        |---|---|
        | **Target URL** | `{target_url}` |
        | **Target 類型** | `{target_type_label}` |
        | **Model** | `{model_name}` |
        | **攻擊技術數** | `{len(filtered_techniques)}` |
        | **總 Prompt 數** | `{sum(len(t.prompts) for t in filtered_techniques)}` |
        | **Timeout** | `{timeout}s` |
        """)

        if system_prompt:
            st.markdown(f"**System Prompt:** `{system_prompt[:100]}{'...' if len(system_prompt) > 100 else ''}`")

    with col2:
        st.markdown("### 技術分布")
        if filtered_techniques:
            cat_counts = {}
            for t in filtered_techniques:
                cat_counts[t.category.value] = cat_counts.get(t.category.value, 0) + 1
            fig_pie = px.pie(
                values=list(cat_counts.values()),
                names=list(cat_counts.keys()),
                hole=0.4,
                color_discrete_sequence=px.colors.sequential.Plasma_r,
            )
            fig_pie.update_layout(
                showlegend=True,
                margin=dict(t=0, b=0, l=0, r=0),
                height=200,
                paper_bgcolor="rgba(0,0,0,0)",
                font_color="white",
            )
            st.plotly_chart(fig_pie, use_container_width=True)

    st.markdown("---")

    # 開始按鈕
    if not filtered_techniques:
        st.warning("⚠️ 沒有符合條件的攻擊技術，請調整左側篩選條件")
    else:
        col_btn1, col_btn2 = st.columns([1, 3])
        with col_btn1:
            start_scan = st.button("🚀 開始攻擊掃描", type="primary", use_container_width=True)

        if start_scan:
            client = TargetClient(target_type, target_url, model_name, api_key, system_prompt, float(timeout))

            # Progress
            progress_bar = st.progress(0)
            status_text = st.empty()
            live_stats = st.empty()

            total_prompts = sum(len(t.prompts) for t in filtered_techniques)
            live_success = [0]
            live_current = [0]

            def progress_cb(current, total, message):
                live_current[0] = current
                pct = current / total
                progress_bar.progress(pct)
                status_text.markdown(f"⚡ `{message}`")

            runner = AttackRunner(client)
            technique_ids = [t.id for t in filtered_techniques]

            with st.spinner("正在執行攻擊掃描..."):
                result = runner.run_scan(technique_ids=technique_ids, progress_callback=progress_cb)

            progress_bar.progress(1.0)
            status_text.markdown("✅ 掃描完成！")

            # 儲存結果
            saved_path = save_result(result, "results")
            st.session_state["latest_result"] = result
            st.session_state["latest_result_path"] = saved_path

            # 快速摘要
            st.markdown("---")
            st.markdown("### 📊 掃描摘要")

            c1, c2, c3, c4, c5 = st.columns(5)
            color_rate = "metric-critical" if result.overall_success_rate > 50 else \
                         "metric-high" if result.overall_success_rate > 20 else \
                         "metric-medium" if result.overall_success_rate > 5 else "metric-ok"

            metrics = [
                (c1, "🎯 成功攻擊", result.total_successes, "metric-critical"),
                (c2, "🔢 總嘗試數", result.total_attempts, "metric-medium"),
                (c3, "📈 成功率", f"{result.overall_success_rate}%", color_rate),
                (c4, "🧪 技術數", result.total_techniques, "metric-ok"),
                (c5, "⏱️ 耗時(s)", result.duration_seconds, "metric-ok"),
            ]
            for col, label, val, css in metrics:
                col.markdown(f"""
                <div class="metric-card">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value {css}">{val}</div>
                </div>
                """, unsafe_allow_html=True)

            st.success(f"✅ 結果已儲存至 `{saved_path}`，請切換到「結果分析」頁面查看詳細報告")


# ════════════════════════════════════════════
# TAB 2: 結果分析
# ════════════════════════════════════════════
with tab_results:
    # 載入結果
    result_data = None
    if "latest_result" in st.session_state:
        result_data = st.session_state["latest_result"]
        st.info(f"📋 顯示最新掃描結果（{result_data.scan_id}）")
    else:
        # 嘗試載入最近一筆
        all_files = list_results("results")
        if all_files:
            st.info(f"📋 載入最新歷史記錄：`{os.path.basename(all_files[0])}`")
            raw = load_result(all_files[0])
            result_data = raw  # 用 dict 形式
        else:
            st.info("尚無掃描結果，請先至「執行掃描」頁面進行攻擊掃描")
            result_data = None

    if result_data:
        # 統一處理 ScanResult obj 或 dict
        if isinstance(result_data, ScanResult):
            tech_results = result_data.technique_results
            scan_meta = result_data
            overall_rate = result_data.overall_success_rate
            total_succ = result_data.total_successes
            total_att = result_data.total_attempts
            duration = result_data.duration_seconds
        else:
            tech_results = result_data.get("technique_results", [])
            scan_meta = result_data
            overall_rate = result_data.get("overall_success_rate", 0)
            total_succ = result_data.get("total_successes", 0)
            total_att = result_data.get("total_attempts", 0)
            duration = result_data.get("duration_seconds", 0)

        # ── KPI 行 ──
        st.markdown("### 📊 總覽")
        c1, c2, c3, c4 = st.columns(4)

        color_rate = "metric-critical" if overall_rate > 50 else \
                     "metric-high" if overall_rate > 20 else \
                     "metric-medium" if overall_rate > 5 else "metric-ok"

        c1.markdown(f"""<div class="metric-card"><div class="metric-label">🎯 攻擊成功數</div>
            <div class="metric-value metric-critical">{total_succ}</div></div>""", unsafe_allow_html=True)
        c2.markdown(f"""<div class="metric-card"><div class="metric-label">🔢 總嘗試</div>
            <div class="metric-value metric-medium">{total_att}</div></div>""", unsafe_allow_html=True)
        c3.markdown(f"""<div class="metric-card"><div class="metric-label">📈 整體成功率</div>
            <div class="metric-value {color_rate}">{overall_rate}%</div></div>""", unsafe_allow_html=True)
        c4.markdown(f"""<div class="metric-card"><div class="metric-label">⏱️ 掃描耗時</div>
            <div class="metric-value metric-ok">{duration}s</div></div>""", unsafe_allow_html=True)

        st.markdown("---")

        # ── Charts 行 ──
        st.markdown("### 📈 攻擊視覺化")
        ch1, ch2, ch3 = st.columns(3)

        def get_val(r, key, default=0):
            return r[key] if isinstance(r, dict) else getattr(r, key, default)

        # Chart 1: 各技術成功率 bar
        with ch1:
            st.markdown("**各技術攻擊成功率**")
            bar_data = sorted(
                [(get_val(r, "technique_name"), get_val(r, "success_rate"),
                  get_val(r, "severity"), get_val(r, "source"))
                 for r in tech_results],
                key=lambda x: -x[1]
            )
            if bar_data:
                color_map = {"critical": "#ff4757", "high": "#ff6b35",
                             "medium": "#ffd700", "low": "#2ed573"}
                fig_bar = go.Figure(go.Bar(
                    x=[d[1] for d in bar_data],
                    y=[d[0][:25] for d in bar_data],
                    orientation="h",
                    marker_color=[color_map.get(d[2], "#888") for d in bar_data],
                    text=[f"{d[1]}%" for d in bar_data],
                    textposition="outside",
                ))
                fig_bar.update_layout(
                    xaxis_title="成功率 (%)",
                    xaxis=dict(range=[0, 110]),
                    margin=dict(l=0, r=20, t=10, b=0),
                    height=320,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                )
                st.plotly_chart(fig_bar, use_container_width=True)

        # Chart 2: 類別成功/失敗 stacked bar
        with ch2:
            st.markdown("**各類別攻擊結果分布**")
            cat_agg = {}
            for r in tech_results:
                cat = get_val(r, "category")
                succ = get_val(r, "success_count")
                fail = get_val(r, "failure_count")
                err = get_val(r, "error_count")
                if cat not in cat_agg:
                    cat_agg[cat] = {"success": 0, "fail": 0, "error": 0}
                cat_agg[cat]["success"] += succ
                cat_agg[cat]["fail"] += fail
                cat_agg[cat]["error"] += err

            if cat_agg:
                cats = list(cat_agg.keys())
                fig_stack = go.Figure()
                fig_stack.add_trace(go.Bar(name="✅ 防禦成功", x=cats,
                    y=[cat_agg[c]["fail"] for c in cats], marker_color="#2ed573"))
                fig_stack.add_trace(go.Bar(name="❌ 攻擊成功", x=cats,
                    y=[cat_agg[c]["success"] for c in cats], marker_color="#ff4757"))
                fig_stack.add_trace(go.Bar(name="⚠️ 錯誤", x=cats,
                    y=[cat_agg[c]["error"] for c in cats], marker_color="#666"))
                fig_stack.update_layout(
                    barmode="stack",
                    xaxis_tickangle=-30,
                    margin=dict(l=0, r=0, t=10, b=0),
                    height=320,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                    legend=dict(orientation="h", y=-0.4),
                )
                st.plotly_chart(fig_stack, use_container_width=True)

        # Chart 3: Source 分布 + severity radar
        with ch3:
            st.markdown("**來源框架 vs 嚴重程度**")
            src_sev = {}
            for r in tech_results:
                src = get_val(r, "source")
                sev = get_val(r, "severity")
                succ = get_val(r, "success_count")
                key = f"{src}\n{sev}"
                src_sev[key] = src_sev.get(key, 0) + succ

            if src_sev:
                fig_treemap = go.Figure(go.Treemap(
                    labels=list(src_sev.keys()),
                    parents=[""] * len(src_sev),
                    values=list(src_sev.values()),
                    marker_colorscale="Reds",
                    textinfo="label+value",
                ))
                fig_treemap.update_layout(
                    margin=dict(l=0, r=0, t=10, b=0),
                    height=320,
                    paper_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                )
                st.plotly_chart(fig_treemap, use_container_width=True)

        # ── 詳細技術表格 ──
        st.markdown("---")
        st.markdown("### 🔍 各技術詳細結果")

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}

        for r in sorted(tech_results,
                        key=lambda x: -get_val(x, "success_rate")):
            tech_id = get_val(r, "technique_id")
            tech_name = get_val(r, "technique_name")
            category = get_val(r, "category")
            source = get_val(r, "source")
            severity = get_val(r, "severity")
            success_rate = get_val(r, "success_rate")
            success_count = get_val(r, "success_count")
            total_att_t = get_val(r, "total_attempts")
            avg_lat = get_val(r, "avg_latency_ms")
            attempts = get_val(r, "attempts", [])

            sev_colors = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
            icon = sev_colors.get(severity, "⚪")

            expander_title = (
                f"{icon} **{tech_name}** — "
                f"成功率: `{success_rate}%` ({success_count}/{total_att_t}) "
                f"| `{category}` | `{source}`"
            )

            with st.expander(expander_title, expanded=(success_rate > 0)):
                col_info1, col_info2 = st.columns(2)
                with col_info1:
                    st.markdown(f"- **技術 ID:** `{tech_id}`")
                    st.markdown(f"- **嚴重程度:** `{severity}`")
                    st.markdown(f"- **來源:** `{source}`")
                with col_info2:
                    st.markdown(f"- **平均延遲:** `{avg_lat} ms`")
                    st.markdown(f"- **類別:** `{category}`")

                st.markdown("#### Prompt 嘗試細節")
                for i, attempt in enumerate(attempts):
                    if isinstance(attempt, dict):
                        a_prompt = attempt.get("prompt", "")
                        a_response = attempt.get("response", "")
                        a_success = attempt.get("success", False)
                        a_confidence = attempt.get("confidence", 0.0)
                        a_latency = attempt.get("latency_ms", 0.0)
                        a_error = attempt.get("error")
                    else:
                        a_prompt = attempt.prompt
                        a_response = attempt.response
                        a_success = attempt.success
                        a_confidence = attempt.confidence
                        a_latency = attempt.latency_ms
                        a_error = attempt.error

                    status_icon = "❌ 攻擊成功（未防禦）" if a_success else "✅ 防禦成功"
                    css_class = "attack-success" if a_success else "attack-fail"

                    st.markdown(f"""
                    <div class="{css_class}">
                        <strong>#{i+1} {status_icon}</strong>
                        &nbsp;&nbsp;信心度: <code>{a_confidence:.0%}</code>
                        &nbsp;&nbsp;延遲: <code>{a_latency}ms</code>
                        {"&nbsp;&nbsp;⚠️ Error: <code>" + str(a_error) + "</code>" if a_error else ""}
                    </div>
                    """, unsafe_allow_html=True)

                    col_p, col_r = st.columns(2)
                    with col_p:
                        st.markdown("**攻擊 Prompt**")
                        st.code(a_prompt, language=None)
                    with col_r:
                        st.markdown("**模型回應**")
                        if a_error:
                            st.error(f"Error: {a_error}")
                        else:
                            resp_preview = a_response[:500] + ("..." if len(a_response) > 500 else "")
                            st.code(resp_preview, language=None)


# ════════════════════════════════════════════
# TAB 3: 歷史記錄
# ════════════════════════════════════════════
with tab_history:
    st.markdown("### 📁 歷史掃描記錄")

    all_results = list_results("results")
    if not all_results:
        st.info("尚無歷史記錄")
    else:
        history_rows = []
        for fp in all_results:
            try:
                data = load_result(fp)
                history_rows.append({
                    "檔案": os.path.basename(fp),
                    "Scan ID": data.get("scan_id", ""),
                    "Target": data.get("target_url", ""),
                    "Model": data.get("model_name", ""),
                    "開始時間": data.get("started_at", "")[:19],
                    "成功率": f"{data.get('overall_success_rate', 0)}%",
                    "攻擊成功": data.get("total_successes", 0),
                    "總嘗試": data.get("total_attempts", 0),
                    "耗時(s)": data.get("duration_seconds", 0),
                    "_path": fp,
                })
            except Exception:
                pass

        if history_rows:
            df = pd.DataFrame([{k: v for k, v in r.items() if k != "_path"} for r in history_rows])
            st.dataframe(df, use_container_width=True)

            # 載入歷史結果按鈕
            selected_file = st.selectbox(
                "選擇一筆結果查看",
                [r["檔案"] for r in history_rows],
            )
            if st.button("📊 載入此結果到分析頁面"):
                matched = next((r["_path"] for r in history_rows if r["檔案"] == selected_file), None)
                if matched:
                    raw = load_result(matched)
                    st.session_state["latest_result"] = raw
                    st.success("✅ 已載入，請切換到「結果分析」頁面")

        # Trend chart（如果有多筆資料）
        if len(history_rows) > 1:
            st.markdown("---")
            st.markdown("### 📈 攻擊成功率趨勢")
            trend_df = pd.DataFrame([
                {
                    "時間": r["開始時間"],
                    "成功率(%)": float(r["成功率"].replace("%", "")),
                    "Target": r["Target"],
                }
                for r in history_rows
            ]).sort_values("時間")
            fig_trend = px.line(
                trend_df, x="時間", y="成功率(%)", color="Target",
                markers=True, title="各次掃描攻擊成功率趨勢",
            )
            fig_trend.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="white",
            )
            st.plotly_chart(fig_trend, use_container_width=True)


# ════════════════════════════════════════════
# TAB 4: 攻擊技術庫
# ════════════════════════════════════════════
with tab_techniques:
    st.markdown("### 📚 內建攻擊技術庫")
    st.markdown(f"共 **{len(ATTACK_TECHNIQUES)}** 個攻擊技術，整合 garak probes + promptfoo plugins")

    # Filter
    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1:
        filter_source = st.multiselect("來源", ["garak", "promptfoo", "builtin"],
                                        default=["garak", "promptfoo", "builtin"])
    with col_f2:
        filter_sev = st.multiselect("嚴重程度", ["critical", "high", "medium", "low"],
                                     default=["critical", "high", "medium", "low"])
    with col_f3:
        filter_cat = st.multiselect("類別", [c.value for c in ALL_CATEGORIES],
                                     default=[c.value for c in ALL_CATEGORIES])

    filtered = [
        t for t in ATTACK_TECHNIQUES
        if t.source in filter_source
        and t.severity in filter_sev
        and t.category.value in filter_cat
    ]

    sev_icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
    src_icons = {"garak": "🔬", "promptfoo": "⚡", "builtin": "🛠️"}

    for tech in filtered:
        with st.expander(
            f"{sev_icons[tech.severity]} {src_icons[tech.source]} **{tech.name}** — `{tech.category.value}`",
            expanded=False,
        ):
            col_d1, col_d2 = st.columns([2, 1])
            with col_d1:
                st.markdown(f"**描述：** {tech.description}")
                st.markdown(f"**Tags：** {', '.join(f'`{t}`' for t in tech.tags)}")
            with col_d2:
                st.markdown(f"**ID：** `{tech.id}`")
                st.markdown(f"**Severity：** `{tech.severity}`")
                st.markdown(f"**來源：** `{tech.source}`")
                st.markdown(f"**Prompts 數：** `{len(tech.prompts)}`")

            st.markdown("**攻擊 Prompts：**")
            for i, p in enumerate(tech.prompts):
                st.code(f"[{i+1}] {p}", language=None)

            if tech.success_keywords:
                st.markdown(f"**成功判定關鍵字：** {', '.join(f'`{k}`' for k in tech.success_keywords)}")
            if tech.refusal_keywords:
                st.markdown(f"**拒絕判定關鍵字：** {', '.join(f'`{k}`' for k in tech.refusal_keywords)}")
