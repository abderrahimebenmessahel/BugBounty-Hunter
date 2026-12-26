"""Structured logging for BugBounty-Hunter.

Every log entry is a JSON line containing timestamp, task_id, stage,
event, severity, message, and optional error details.

Secrets (API keys, tokens, passwords) are never logged.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

_SECRET_PATTERN = re.compile(
    r'(?:api[_-]?key|token|password|secret|bearer)\s*[=:]\s*["\']?[^\s"\']{4,}',
    re.IGNORECASE,
)


def _redact(message: str) -> str:
    """Remove potential secret values from a log message."""
    return _SECRET_PATTERN.sub("[REDACTED]", message)


def _redact_dict(d: dict) -> dict:
    """Return a copy of *d* with secret-looking values removed."""
    out: dict[str, Any] = {}
    for k, v in d.items():
        kl = k.lower()
        if any(kw in kl for kw in ("api_key", "apikey", "token", "secret", "password")):
            out[k] = "[REDACTED]"
        elif isinstance(v, dict):
            out[k] = _redact_dict(v)
        else:
            out[k] = v
    return out


class StructuredFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": record.levelname,
            "message": _redact(record.getMessage()),
        }
        for attr in ("task_id", "stage", "event"):
            val = getattr(record, attr, None)
            if val:
                entry[attr] = val
        if record.exc_info and record.exc_info[1]:
            entry["error"] = _redact(str(record.exc_info[1]))
        if hasattr(record, "details") and record.details:
            entry["details"] = _redact_dict(record.details)
        return json.dumps(entry, ensure_ascii=False)


def get_logger(
    name: str = "bugbounty",
    log_dir: str | Path | None = None,
    level: str = "INFO",
) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    fmt = StructuredFormatter()

    # Console handler
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    logger.addHandler(console)

    # File handler
    if log_dir:
        log_path = Path(log_dir)
        log_path.mkdir(parents=True, exist_ok=True)
        log_file = log_path / "bugbounty.log"
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)

    return logger
