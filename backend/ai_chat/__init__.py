"""ARGUS Phase 3 — Read-only, ID-grounded local AI Chat (`backend/ai_chat/`)."""

from .chat_output_validator import validate_chat_response
from .chat_service import ChatService, chat_service

__all__ = ["ChatService", "chat_service", "validate_chat_response"]
