"""Structured error codes and exception type for tfrenzy_shield."""

from typing import Any, Dict, Optional


class ShieldVerificationError(Exception):
    """Raised when require_license is used and license verification fails."""

    def __init__(
        self,
        code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details = details or {}
