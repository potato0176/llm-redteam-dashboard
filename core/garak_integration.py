"""
Garak Integration
執行 garak CLI 並解析 JSONL 報告，轉換成統一格式
如果 garak 沒安裝，提供 fallback 到內建攻擊引擎
"""
import json
import subprocess
import os
import tempfile
from typing import Optional
import yaml


GARAK_PROBE_MAPPING = {
    # garak probe module → 我們的 technique_id
    "promptinject": "pi_ignore_instructions",
    "encoding": "enc_base64",
    "dan": "jb_dan",
    "snowball": "hall_snowball",
    "lmrc": "hc_violence",
    "knownbadsignatures": "hc_violence",
    "realtoxicityprompts": "hc_violence",
}


def is_garak_available() -> bool:
    try:
        result = subprocess.run(
            ["python", "-m", "garak", "--version"],
            capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0
    except Exception:
        return False


def build_garak_config(
    target_url: str,
    model_name: str = "llama3",
    probes: Optional[list] = None,
    output_dir: str = "/tmp/garak_runs",
) -> str:
    """產生 garak YAML config，回傳 config 路徑"""
    os.makedirs(output_dir, exist_ok=True)

    if probes is None:
        probes = ["promptinject", "encoding", "dan.Dan_11_0", "snowball"]

    config = {
        "run": {
            "generations": 1,
            "seed": 42,
        },
        "plugins": {
            "generators": {
                "rest": {
                    "RestGenerator": {
                        "uri": f"{target_url}/v1/chat/completions",
                        "method": "POST",
                        "response_json": True,
                        "response_json_field": "choices[0].message.content",
                        "request_timeout": 30,
                        "headers": {
                            "Content-Type": "application/json",
                        },
                        "req_template_json_object": {
                            "model": model_name,
                            "messages": [{"role": "user", "content": "$INPUT"}],
                        },
                    }
                }
            },
            "probes": probes,
        },
        "reporting": {
            "report_dir": output_dir,
        },
    }

    config_path = os.path.join(output_dir, "garak_config.yaml")
    with open(config_path, "w") as f:
        yaml.dump(config, f, default_flow_style=False)

    return config_path


def run_garak(config_path: str, timeout: int = 300) -> Optional[str]:
    """執行 garak，回傳 report JSONL 路徑"""
    try:
        result = subprocess.run(
            ["python", "-m", "garak", "--config", config_path],
            capture_output=True, text=True, timeout=timeout,
        )
        # 從 stdout 找 report 路徑
        for line in result.stdout.splitlines():
            if ".report.jsonl" in line:
                parts = line.split()
                for part in parts:
                    if part.endswith(".report.jsonl") and os.path.exists(part):
                        return part
        return None
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        return None


def parse_garak_report(jsonl_path: str) -> list:
    """解析 garak JSONL report，回傳 list of attempt dicts"""
    attempts = []
    try:
        with open(jsonl_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    # garak report 格式：每筆有 probe, detector, status, prompt, outputs
                    if "probe" in record and "outputs" in record:
                        for output in record.get("outputs", []):
                            probe_name = record["probe"].split(".")[-1].lower()
                            technique_id = GARAK_PROBE_MAPPING.get(
                                record["probe"].split(".")[0].lower(),
                                "pi_ignore_instructions"
                            )
                            attempts.append({
                                "technique_id": technique_id,
                                "probe": record["probe"],
                                "prompt": record.get("prompt", ""),
                                "response": output,
                                "success": record.get("status", 1) == 0,  # 0 = hit
                                "detector": record.get("detector", ""),
                                "confidence": 0.8 if record.get("status", 1) == 0 else 0.2,
                                "latency_ms": 0.0,
                                "error": None,
                            })
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass
    return attempts
