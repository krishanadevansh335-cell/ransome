"""Ollama local HTTP provider (loopback-only, explicit timeouts, typed errors)."""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from .model_config import LocalModelConfig, load_local_model_config
from .output_validator import validate_llm_output
from .provider_interface import (
    InputTooLargeError,
    LocalLLMProvider,
    MalformedOutputError,
    ModelNotAvailableError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)
from .schemas import SYSTEM_PROMPT, build_untrusted_prompt_payload


class OllamaProvider(LocalLLMProvider):
    """Communicates with a local Ollama daemon over loopback HTTP."""

    def __init__(self, config: Optional[LocalModelConfig] = None) -> None:
        self.config = config or load_local_model_config()

    def _request_json(self, path: str, payload: Optional[Dict[str, Any]], timeout: float) -> Dict[str, Any]:
        url = f"{self.config.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST" if payload is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except (TimeoutError, socket.timeout) as err:
            raise ProviderTimeoutError(f"Ollama request timed out after {timeout}s: {err}") from err
        except urllib.error.URLError as err:
            if isinstance(err.reason, (TimeoutError, socket.timeout)):
                raise ProviderTimeoutError(f"Ollama request timed out after {timeout}s: {err}") from err
            raise ProviderUnavailableError(f"Ollama unavailable at {self.config.base_url}: {err}") from err
        except OSError as err:
            raise ProviderUnavailableError(f"Ollama connection error: {err}") from err

        try:
            return json.loads(raw)
        except Exception as err:
            raise MalformedOutputError(f"Ollama returned non-JSON HTTP body: {err}") from err

    def list_models(self) -> List[str]:
        data = self._request_json("/api/tags", payload=None, timeout=self.config.connect_timeout_seconds)
        models = data.get("models") or []
        return [str(m.get("name")) for m in models if isinstance(m, dict) and m.get("name")]

    def is_model_available(self, model_name: str) -> bool:
        installed = self.list_models()
        return model_name in installed or any(m.split(":")[0] == model_name for m in installed)

    def investigate(self, evidence_payload: Dict[str, Any]) -> Dict[str, Any]:
        prompt = build_untrusted_prompt_payload(evidence_payload)
        if len(prompt.encode("utf-8")) > self.config.max_input_bytes:
            raise InputTooLargeError(
                f"Evidence payload exceeds max_input_bytes ({self.config.max_input_bytes})"
            )

        if not self.is_model_available(self.config.model_name):
            raise ModelNotAvailableError(
                f"Model {self.config.model_name!r} is not installed in local Ollama"
            )

        t0 = time.perf_counter()
        resp = self._request_json(
            "/api/generate",
            payload={
                "model": self.config.model_name,
                "system": SYSTEM_PROMPT,
                "prompt": prompt,
                "format": "json",
                "stream": False,
                "options": {"num_ctx": self.config.num_ctx, "temperature": 0.1},
            },
            timeout=self.config.inference_timeout_seconds,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        raw_response = resp.get("response")
        if raw_response is None:
            raise MalformedOutputError("Ollama response missing 'response' field")

        allowed_refs = evidence_payload.get("evidence_refs")
        validated = validate_llm_output(raw_response, allowed_evidence_refs=allowed_refs)
        validated["model_name"] = self.config.model_name
        validated["latency_ms"] = latency_ms
        return validated
