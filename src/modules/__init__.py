"""The pipeline stages of CVulnPredictor, run in order by main.py."""

import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"


def write_json(path: Path, data, *, indent: int | None = 2) -> None:
    """Write `data` as JSON (gzip-compressed for *.gz); the rename keeps a crash from leaving a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    text = json.dumps(data, indent=indent, ensure_ascii=False).encode()
    tmp.write_bytes(gzip.compress(text, compresslevel=6) if path.suffix == ".gz" else text)
    tmp.replace(path)


def read_json(path: Path):
    data = path.read_bytes()
    return json.loads(gzip.decompress(data) if path.suffix == ".gz" else data)
