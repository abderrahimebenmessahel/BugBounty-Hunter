from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"
REPORT_DIR = PROJECT_ROOT / "reports"


@dataclass
class ProviderConfig:
    name: str
    model: str
    api_key_env: str  # env var name, never the key itself
    base_url: str = ""
    enabled: bool = True
    priority: int = 0
    timeout_seconds: int = 120

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> ProviderConfig:
        return cls(**data)


@dataclass
class Settings:
    project_name: str = "BugBounty-Hunter"
    version: str = "1.0.0"
    data_dir: str = str(DATA_DIR)
    log_dir: str = str(LOG_DIR)
    report_dir: str = str(REPORT_DIR)
    log_level: str = "INFO"
    providers: list[ProviderConfig] = field(default_factory=list)
    default_provider: str = ""
    bugcrowd: dict[str, Any] = field(default_factory=dict)
    hackerone: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "project_name": self.project_name,
            "version": self.version,
            "data_dir": self.data_dir,
            "log_dir": self.log_dir,
            "report_dir": self.report_dir,
            "log_level": self.log_level,
            "providers": [p.to_dict() for p in self.providers],
            "default_provider": self.default_provider,
            "bugcrowd": self.bugcrowd,
            "hackerone": self.hackerone,
            "extra": self.extra,
        }

    def to_json(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def from_dict(cls, data: dict) -> Settings:
        providers = [
            ProviderConfig.from_dict(p) if isinstance(p, dict) else p
            for p in data.get("providers", [])
        ]
        data = dict(data)
        data["providers"] = providers
        return cls(**data)

    @classmethod
    def from_json(cls, path: Path) -> Settings:
        text = path.read_text(encoding="utf-8")
        return cls.from_dict(json.loads(text))

    @classmethod
    def load(cls, config_path: Optional[Path] = None) -> Settings:
        explicit_config = config_path is not None
        if config_path is None:
            config_path = PROJECT_ROOT / "config" / "settings.json"
        if config_path.exists():
            try:
                raw = json.loads(config_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"invalid settings file: {config_path}") from exc
            if not isinstance(raw, dict) or not isinstance(raw.get("data_dir"), str) or not raw["data_dir"].strip():
                raise ValueError("settings data_dir must be a non-empty string")
            settings = cls.from_dict(raw)
            settings._resolve_storage_paths(allow_explicit_temp=explicit_config)
            return settings
        if explicit_config:
            raise ValueError(f"explicit settings file does not exist: {config_path}")
        settings = cls()
        settings.providers = [
            ProviderConfig(
                name="nemotron",
                model="nvidia/nemotron-3-super-120b-a12b:free",
                api_key_env="OPENROUTER_API_KEY",
                priority=0,
            ),
            ProviderConfig(
                name="glm-5-turbo",
                model="glm-5-turbo",
                api_key_env="GLM_API_KEY",
                priority=1,
            ),
            ProviderConfig(
                name="glm-5.3",
                model="glm-5.3",
                api_key_env="GLM_API_KEY",
                priority=2,
            ),
        ]
        settings.default_provider = settings.providers[0].name
        return settings

    def _resolve_storage_paths(self, *, allow_explicit_temp: bool) -> None:
        """Resolve storage deterministically and reject accidental temp drift.

        The checked-in/default configuration is the project-owned persistent
        store. Test isolation and deliberate alternate stores must use an
        explicit configuration file, never mutate the shared default file.
        """
        def resolve(name: str) -> str:
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"settings {name} must be a non-empty string")
            candidate = Path(value).expanduser()
            if not candidate.is_absolute():
                candidate = PROJECT_ROOT / candidate
            return str(candidate.resolve())

        self.data_dir = resolve("data_dir")
        self.log_dir = resolve("log_dir")
        self.report_dir = resolve("report_dir")
        temp_root = Path(tempfile.gettempdir()).resolve()
        if not allow_explicit_temp:
            try:
                Path(self.data_dir).resolve().relative_to(temp_root)
            except ValueError:
                pass
            else:
                raise ValueError(
                    "default settings data_dir must not resolve inside the system temporary directory"
                )

    def ensure_directories(self) -> None:
        for d in (self.data_dir, self.log_dir, self.report_dir):
            Path(d).mkdir(parents=True, exist_ok=True)
        for subdir in ("programs", "scope", "findings", "checkpoints"):
            (Path(self.data_dir) / subdir).mkdir(parents=True, exist_ok=True)
