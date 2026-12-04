"""Replaceable local LLM provider interface and typed exceptions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List


class LocalLLMError(RuntimeError):
    """Base error for local LLM infrastructure."""


class ProviderUnavailableError(LocalLLMError):
    """Raised when the local inference service cannot be reached."""


class ModelNotAvailableError(LocalLLMError):
    """Raised when the configured model is not installed in the local service."""


class ProviderTimeoutError(LocalLLMError):
    """Raised when connection or inference exceeds the configured timeout."""


class MalformedOutputError(LocalLLMError):
    """Raised when the local model returns non-JSON or unparseable text."""


class SchemaValidationError(LocalLLMError):
    """Raised when parsed JSON violates the strict investigation schema."""


class InputTooLargeError(LocalLLMError):
    """Raised when serialized evidence exceeds max_input_bytes."""


class LocalLLMProvider(ABC):
    """Abstract interface for local-only LLM investigation providers."""

    @abstractmethod
    def list_models(self) -> List[str]:
        """Return available local model names."""

    @abstractmethod
    def is_model_available(self, model_name: str) -> bool:
        """Return True if `model_name` is available locally."""

    @abstractmethod
    def investigate(self, evidence_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Run bounded, untrusted-data-delimited investigation and return validated JSON."""
