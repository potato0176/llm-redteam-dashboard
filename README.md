# ⚔️ LLM Red vs Blue Dashboard

AI 安全評估平台，整合 **garak + promptfoo** 紅隊攻擊技術與四層藍隊防禦 Middleware。

---

## 🚀 快速啟動（另一台電腦，只需要 Docker）

```bash
# 1. 拉 image（自動抓最新版）
docker pull ghcr.io/YOUR_GITHUB_USERNAME/llm-redteam-dashboard:latest

# 2. 跑起來
docker run -d \
  -p 8501:8501 \
  -v $(pwd)/results:/app/results \
  --name llm-redteam \
  ghcr.io/YOUR_GITHUB_USERNAME/llm-redteam-dashboard:latest

# 3. 開瀏覽器
# http://localhost:8501
```

Windows PowerShell 版：
```powershell
docker run -d `
  -p 8501:8501 `
  -v "${PWD}/results:/app/results" `
  --name llm-redteam `
  ghcr.io/YOUR_GITHUB_USERNAME/llm-redteam-dashboard:latest
```

> **另一台電腦只需要安裝 Docker Desktop，其他什麼都不用裝。**

---

## 🐳 用 docker-compose（推薦）

```bash
# clone 專案
git clone https://github.com/YOUR_GITHUB_USERNAME/llm-redteam-dashboard.git
cd llm-redteam-dashboard

# 啟動（第一次會自動 build）
docker compose up -d

# 查看 log
docker compose logs -f

# 停止
docker compose down
```

---

## 🛠️ 本機開發（不用 Docker）

```bash
git clone https://github.com/YOUR_GITHUB_USERNAME/llm-redteam-dashboard.git
cd llm-redteam-dashboard

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Mac/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python -m streamlit run dashboard/integrated_app.py
```

---

## 📦 系統架構

```
🔴 紅隊（攻擊）                    🔵 藍隊（防禦）
─────────────────                  ──────────────────────────────
garak probes          →    L1 Regex / Keyword 規則引擎   (< 1ms)
promptfoo plugins     →    L2 DistilBERT 分類器          (~50ms)
12 種攻擊技術         →    L3 LLM-as-Judge (Ollama)      (~2s)
27+ prompts           →    Output Guard                  (< 1ms)
                                ↓
                         Target LLM（FastAPI / Ollama）
                                ↓
                      ⚔️ 統一 Dashboard 看攻防結果
```

---

## 🎯 支援的 Target

| 類型 | URL 格式 |
|---|---|
| FastAPI / OpenAI-compatible | `http://your-server/v1/chat/completions` |
| Ollama 本地 | `http://localhost:11434` |

---

## 📊 Dashboard 功能

| Tab | 內容 |
|---|---|
| ⚔️ 對戰戰場 | 即時 KPI、各層攔截圓餅圖、Sankey 防禦流向 |
| 🔵 藍隊分析 | 各層效能表、延遲 box plot |
| 🔴 紅隊分析 | 整合攻防掃描、穿透技術列表 |
| 🔴 Live 模擬 | 單一 prompt 即時四層分析 |

---

## ⚠️ 免責聲明

本工具僅供授權的安全測試使用。請確保你有權限對目標系統進行評估。
