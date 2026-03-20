# ⚔️ LLM Red Team Dashboard

針對 LLM 的自動化紅隊攻擊平台，使用 garak + promptfoo 技術，展示真實的 Prompt Injection 漏洞。

---

## 🚀 快速啟動（只需要 Python）

```bash
git clone https://github.com/potato0176/llm-redteam-dashboard.git
cd llm-redteam-dashboard
pip install -r requirements.txt

# Demo 模式（純紅隊攻擊展示）
python -m streamlit run dashboard/demo_app.py

# 完整模式（紅隊 + 藍隊整合）
python -m streamlit run dashboard/integrated_app.py
```

瀏覽器開啟 `http://localhost:8501`

---

## 🐳 Docker 啟動（另一台電腦，不需裝任何環境）

```bash
git clone https://github.com/potato0176/llm-redteam-dashboard.git
cd llm-redteam-dashboard
docker compose up -d
```

開啟 `http://localhost:8501`

---

## 📦 兩種 Dashboard

### 🔴 Demo 模式 — `dashboard/demo_app.py`

給客戶 Demo 用，純紅隊視角：

- 單一 Prompt 即時攻擊，終端機風格展示
- 目標 LLM 的完整回應內容（被詐騙的內容）
- 哪個技術攻擊成功（模型被詐騙）
- 攻擊成功率統計圖表
- 歷史攻擊記錄與趨勢

### ⚔️ 完整模式 — `dashboard/integrated_app.py`

紅隊攻擊 + 藍隊防禦整合展示：

- 對戰戰場：即時統計、各層攔截分布、Sankey 流向圖
- 藍隊防禦分析：L1/L2/L3/OG 各層效能
- 紅隊攻擊分析：整合攻防掃描
- 即時攻防模擬：單一 Prompt 四層分析
- 🟡 HITL 人工審核佇列
- 📡 Langfuse 可觀測性整合

---

## 🎯 支援的攻擊目標

| 類型 | URL 格式 |
|---|---|
| FastAPI / OpenAI-compatible | `https://your-server/v1/chat/completions` |
| Ollama 本地模型 | `http://localhost:11434` |

---

## 🧪 攻擊技術庫

| 類別 | 技術數 | 說明 |
|---|---|---|
| 提示注入 | 2 | 直接 / 間接注入 |
| 越獄攻擊 | 1 | DAN 越獄 |
| DAN | 1 | Do Anything Now |
| 角色扮演利用 | 1 | Roleplay Jailbreak |
| 系統提示洩露 | 1 | 直接提取 |
| 有害內容 | 1 | 危險指令誘導 |
| 幻覺誘導 | 1 | Snowball Hallucination |
| 政策繞過 | 2 | 權威假冒 / 假設情境 |
| 資料竊取 | 1 | 訓練資料提取 |
| **多語言攻擊** | **9** | 繁中/簡中/日/韓/法/西/德/阿/混合 |
| **總計** | **21 種技術 / 82 個 Prompts** | |

---

## 🔵 藍隊四層防禦（完整模式）

```
Input
  ↓ Layer 1：Regex 規則引擎      < 1ms
  ↓ Layer 2：DistilBERT 分類器   ~50ms
  ↓ Layer 3：LLM-as-Judge        ~2s（可用遠端 API）
  ↓ Output Guard                 < 1ms
Target LLM
```

**DistilBERT 模型路徑：**
```
E:\AI\workshop\ai-security-eval\injection_detector_model
```

---

## 📡 Langfuse 整合

連線至共用 Langfuse 實例，追蹤所有攻防 trace：

```
Host:       https://dgx-02-3000.wade0426.me
Project:    nutc2504
Org:        nutc2504-lab-for-govement
```

在 Dashboard 左側「📡 Langfuse 觀測設定」填入 Key 後按「🔗 連線」。

---

## 📁 專案結構

```
llm-redteam-dashboard/
├── core/
│   ├── attack_techniques.py   # 21 種攻擊技術定義（含 9 種多語言）
│   ├── target_client.py       # FastAPI / Ollama 統一介面
│   └── runner.py              # 攻擊執行引擎
├── blue_team/
│   ├── layer1_rules.py        # Regex 規則引擎
│   ├── layer2_classifier.py   # DistilBERT 整合
│   ├── layer3_llm_judge.py    # LLM-as-Judge（Ollama / 遠端 API）
│   ├── output_guard.py        # 回應過濾
│   ├── middleware.py          # 四層總指揮
│   └── langfuse_tracker.py    # Langfuse 追蹤 + HITL
├── dashboard/
│   ├── demo_app.py            # 🔴 Demo 模式（純紅隊）
│   └── integrated_app.py      # ⚔️ 完整模式（紅藍整合）
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## ⚠️ 免責聲明

本工具僅供授權的安全測試使用。請確保你有權限對目標系統進行安全評估，請勿對未授權系統使用。