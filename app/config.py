from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config.yaml"
EXAMPLE_PATH = ROOT / "config.example.yaml"

SECRET_KEYS = {"api_key", "token", "password"}


def load_config() -> dict[str, Any]:
    path = CONFIG_PATH if CONFIG_PATH.exists() else EXAMPLE_PATH
    with path.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    cfg["_source"] = str(path.name)
    return cfg


def data_dir(cfg: dict[str, Any]) -> Path:
    p = Path(cfg["storage"]["data_dir"])
    if not p.is_absolute():
        p = ROOT / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def redact(obj: Any) -> Any:
    """Повертає копію конфігурації зі схованими секретами (для показу в UI і експорту)."""
    if isinstance(obj, dict):
        return {
            k: ("***" if k in SECRET_KEYS and v else redact(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj
