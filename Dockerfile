FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p results/blue_team_logs

ENV STREAMLIT_SERVER_PORT=8501
ENV STREAMLIT_SERVER_ADDRESS=0.0.0.0
ENV STREAMLIT_SERVER_HEADLESS=true
ENV STREAMLIT_BROWSER_GATHER_USAGE_STATS=false

# APP_MODE 控制跑哪個 Dashboard
# demo         → 純紅隊攻擊展示（給客戶 demo 用）
# integrated   → 紅隊 + 藍隊完整版
ENV APP_MODE=demo

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s \
    CMD curl -f http://localhost:8501/_stcore/health || exit 1

CMD ["sh", "-c", \
     "if [ \"$APP_MODE\" = 'integrated' ]; then \
        python -m streamlit run dashboard/integrated_app.py; \
      else \
        python -m streamlit run dashboard/demo_app.py; \
      fi"]