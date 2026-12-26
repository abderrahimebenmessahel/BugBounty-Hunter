from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypeVar, Type, Callable, Optional

T = TypeVar("T")


class StateStore:
    """File-based persistent store for serializable objects.

    Each record is a JSON file keyed by its ID inside a designated subdirectory.
    """

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, record_id: str) -> Path:
        safe_id = record_id.replace("/", "_").replace("\\", "_")
        return self.base_dir / f"{safe_id}.json"

    def save(self, record_id: str, data: dict) -> Path:
        path = self._path(record_id)
        path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return path

    def load(self, record_id: str) -> Optional[dict]:
        path = self._path(record_id)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def delete(self, record_id: str) -> bool:
        path = self._path(record_id)
        if path.exists():
            path.unlink()
            return True
        return False

    def list_ids(self) -> list[str]:
        ids = []
        for p in sorted(self.base_dir.glob("*.json")):
            ids.append(p.stem)
        return ids

    def load_all(self) -> list[dict]:
        results = []
        for rid in self.list_ids():
            data = self.load(rid)
            if data is not None:
                results.append(data)
        return results
