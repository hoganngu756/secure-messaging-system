# Owner: shared
"""Loading of config.json."""

import json
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Return the parsed configuration.

    Reads ``path``, or config.json at the repo root when ``path`` is None.
    Raises OSError if the file cannot be read and json.JSONDecodeError if it
    is not valid JSON.
    """
    target = DEFAULT_CONFIG_PATH if path is None else Path(path)
    with target.open(encoding="utf-8") as handle:
        return json.load(handle)
