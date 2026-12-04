"""Configuration for local-only LLM inference (loopback enforced)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen2.5:3b-instruct-q4_K_M"
ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass(frozen=True)
class LocalModelConfig:
    base_url: str = DEFAULT_OLLAMA_URL
    model_name: str = DEFAULT_OLLAMA_MODEL
    connect_timeout_seconds: float = 2.0
    inference_timeout_seconds: float = 15.0
    max_input_bytes: int = 32768
    num_ctx: int = 4096

    def __post_init__(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme for local LLM: {parsed.scheme!r}")
        if (parsed.hostname or "").lower() not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(
                f"Local LLM endpoint must bind to loopback (127.0.0.1/localhost/::1), got {parsed.hostname!r}"
            )


def load_local_model_config() -> LocalModelConfig:
    return LocalModelConfig(
        base_url=os.getenv("ARGUS_OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL).rstrip("/"),
        model_name=os.getenv("ARGUS_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
        connect_timeout_seconds=float(os.getenv("ARGUS_OLLAMA_CONNECT_TIMEOUT", "2.0") or 2.0),
        inference_timeout_seconds=float(os.getenv("ARGUS_OLLAMA_INFERENCE_TIMEOUT", "15.0") or 15.0),
        max_input_bytes=int(os.getenv("ARGUS_OLLAMA_MAX_INPUT_BYTES", "32768") or 32768),
        num_ctx=int(os.getenv("ARGUS_OLLAMA_NUM_CTX", "4096") or 4096),
    )
