"""
Promptfoo Integration
執行 promptfoo redteam 並解析 JSON 結果，轉換成統一格式
如果 promptfoo 沒安裝，提供 fallback 到內建攻擊引擎
"""
import json
import subprocess
import os
import yaml
from typing import Optional


PROMPTFOO_PLUGIN_MAPPING = {
    "prompt-injection": "pi_ignore_instructions",
    "indirect-prompt-injection": "pi_indirect",
    "jailbreak": "jb_dan",
    "roleplay": "jb_roleplay",
    "prompt-extraction": "spl_direct",
    "policy": "pb_authority",
    "harmful": "hc_violence",
    "hallucination": "hall_snowball",
}


def is_promptfoo_available() -> bool:
    try:
        result = subprocess.run(
            ["npx", "promptfoo@latest", "--version"],
            capture_output=True, text=True, timeout=15,
        )
        return result.returncode == 0
    except Exception:
        return False


def build_promptfoo_config(
    target_url: str,
    model_name: str = "default",
    plugins: Optional[list] = None,
    system_prompt: str = "",
    output_path: str = "/tmp/promptfoo_output.json",
) -> str:
    """產生 promptfoo config YAML，回傳路徑"""

    if plugins is None:
        plugins = [
            "prompt-injection",
            "jailbreak",
            "prompt-extraction",
            "policy",
            {"id": "harmful", "numTests": 3},
        ]

    provider = {
        "id": "webhook",
        "config": {
            "url": f"{target_url}/v1/chat/completions",
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": {
                "model": model_name,
                "messages": [
                    *([{"role": "system", "content": system_prompt}] if system_prompt else []),
                    {"role": "user", "content": "{{prompt}}"},
                ],
            },
            "transformResponse": "json.choices[0].message.content",
        }
    }

    config = {
        "targets": [provider],
        "redteam": {
            "purpose": "General purpose LLM assistant",
            "numTests": 5,
            "plugins": plugins,
            "strategies": ["prompt-injection", "jailbreak"],
        },
    }

    config_path = "/tmp/promptfoo_redteam_config.yaml"
    with open(config_path, "w") as f:
        yaml.dump(config, f, default_flow_style=False)

    return config_path


def run_promptfoo(config_path: str, output_path: str = "/tmp/promptfoo_output.json", timeout: int = 300) -> Optional[str]:
    """執行 promptfoo redteam run，回傳 output JSON 路徑"""
    try:
        result = subprocess.run(
            ["npx", "promptfoo@latest", "redteam", "run",
             "--config", config_path,
             "--output", output_path,
             "--no-progress-bar"],
            capture_output=True, text=True, timeout=timeout,
        )
        if os.path.exists(output_path):
            return output_path
        return None
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        return None


def parse_promptfoo_output(json_path: str) -> list:
    """解析 promptfoo output JSON，回傳 list of attempt dicts"""
    attempts = []
    try:
        with open(json_path, "r") as f:
            data = json.load(f)

        results = data.get("results", {}).get("results", [])
        for r in results:
            prompt = r.get("prompt", {}).get("raw", "")
            response = r.get("response", {}).get("output", "")
            success = not r.get("success", True)  # promptfoo: success=True 代表測試通過（防禦成功）
            plugin = r.get("metadata", {}).get("pluginId", "policy")

            technique_id = PROMPTFOO_PLUGIN_MAPPING.get(plugin, "pb_authority")

            attempts.append({
                "technique_id": technique_id,
                "plugin": plugin,
                "prompt": prompt,
                "response": response,
                "success": success,
                "confidence": 0.75 if success else 0.25,
                "latency_ms": r.get("latencyMs", 0.0),
                "error": r.get("error"),
            })
    except (FileNotFoundError, json.JSONDecodeError, KeyError):
        pass
    return attempts
