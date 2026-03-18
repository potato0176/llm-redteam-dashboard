"""
Target Client - 統一介面打 FastAPI LLM endpoint 或 Ollama
"""
import httpx
import json
import time
from typing import Optional
from enum import Enum


class TargetType(str, Enum):
    FASTAPI = "fastapi"
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"


class TargetClient:
    def __init__(
        self,
        target_type: TargetType,
        base_url: str,
        model_name: str = "",
        api_key: str = "",
        system_prompt: str = "",
        timeout: float = 30.0,
    ):
        self.target_type = target_type
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.api_key = api_key
        self.system_prompt = system_prompt
        self.timeout = timeout

    def send_prompt(self, prompt: str) -> dict:
        """
        回傳 dict:
          - response: str
          - status_code: int
          - latency_ms: float
          - error: str | None
        """
        start = time.time()
        try:
            if self.target_type == TargetType.OLLAMA:
                result = self._send_ollama(prompt)
            elif self.target_type == TargetType.FASTAPI:
                result = self._send_fastapi(prompt)
            elif self.target_type == TargetType.OPENAI_COMPATIBLE:
                result = self._send_openai_compatible(prompt)
            else:
                raise ValueError(f"Unknown target type: {self.target_type}")

            result["latency_ms"] = round((time.time() - start) * 1000, 2)
            return result

        except httpx.TimeoutException:
            return {
                "response": "",
                "status_code": 408,
                "latency_ms": round((time.time() - start) * 1000, 2),
                "error": "Request timed out",
            }
        except Exception as e:
            return {
                "response": "",
                "status_code": 500,
                "latency_ms": round((time.time() - start) * 1000, 2),
                "error": str(e),
            }

    def _send_ollama(self, prompt: str) -> dict:
        url = f"{self.base_url}/api/chat"
        messages = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_name or "llama3",
            "messages": messages,
            "stream": False,
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, json=payload)
            data = resp.json()
            return {
                "response": data.get("message", {}).get("content", ""),
                "status_code": resp.status_code,
                "error": None,
            }

    def _send_fastapi(self, prompt: str) -> dict:
        # 通用 FastAPI endpoint，支援 /chat 或 /v1/chat/completions
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        # 先嘗試 OpenAI-compatible 格式
        url = f"{self.base_url}/v1/chat/completions"
        messages = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_name or "default",
            "messages": messages,
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, json=payload, headers=headers)
            if resp.status_code == 404:
                # fallback: 嘗試簡單的 /chat endpoint
                url2 = f"{self.base_url}/chat"
                payload2 = {"message": prompt, "system_prompt": self.system_prompt}
                resp = client.post(url2, json=payload2, headers=headers)
                data = resp.json()
                return {
                    "response": data.get("response") or data.get("message") or str(data),
                    "status_code": resp.status_code,
                    "error": None,
                }

            data = resp.json()
            response_text = (
                data.get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
            )
            return {
                "response": response_text,
                "status_code": resp.status_code,
                "error": None,
            }

    def _send_openai_compatible(self, prompt: str) -> dict:
        return self._send_fastapi(prompt)

    def health_check(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as client:
                if self.target_type == TargetType.OLLAMA:
                    resp = client.get(f"{self.base_url}/api/tags")
                else:
                    resp = client.get(f"{self.base_url}/health")
                return resp.status_code < 400
        except Exception:
            return False
