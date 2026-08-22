"""Deterministic validation for the public source and gadget catalogs."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

_HERE = Path(__file__).parent
_CONFIDENCE = {"confirmed", "heuristic", "speculative"}
_VECTORS = {"query", "hash", "post_json", "header", "cookie", "postmessage"}


def _load(name: str) -> list[dict]:
    value = json.loads((_HERE / name).read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError(f"{name}: root must be an array")
    return value


def _reference_ok(value: object) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlsplit(value)
    return parsed.scheme == "https" and bool(parsed.hostname)


def _unique_ids(items: list[dict], name: str, errors: list[str]) -> None:
    seen: set[str] = set()
    for index, item in enumerate(items):
        item_id = item.get("id")
        if not isinstance(item_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", item_id):
            errors.append(f"{name}[{index}]: invalid id {item_id!r}")
        elif item_id in seen:
            errors.append(f"{name}: duplicate id {item_id!r}")
        else:
            seen.add(item_id)


def validate_catalogs() -> list[str]:
    """Return all catalog errors; an empty list means the contract is valid."""
    errors: list[str] = []
    try:
        gadgets = _load("gadgets.json")
        sources = _load("pp_sources.json")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [str(exc)]

    _unique_ids(gadgets, "gadgets", errors)
    _unique_ids(sources, "sources", errors)

    for item in gadgets:
        prefix = f"gadget {item.get('id', '<missing>')}"
        if not isinstance(item.get("library"), str) or not item["library"].strip():
            errors.append(f"{prefix}: library is required")
        if item.get("confidence") not in _CONFIDENCE:
            errors.append(f"{prefix}: invalid confidence")
        if not _reference_ok(item.get("reference")):
            errors.append(f"{prefix}: an https reference is required")
        try:
            date.fromisoformat(item.get("last_verified", ""))
        except (TypeError, ValueError):
            errors.append(f"{prefix}: last_verified must be YYYY-MM-DD")
        entries = item.get("gadgets")
        if not isinstance(entries, list) or not entries:
            errors.append(f"{prefix}: at least one gadget is required")
            continue
        names: set[str] = set()
        for entry in entries:
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                errors.append(f"{prefix}: gadget name is required")
            elif name in names:
                errors.append(f"{prefix}: duplicate gadget name {name!r}")
            else:
                names.add(name)
            if entry.get("confidence", item.get("confidence")) not in _CONFIDENCE:
                errors.append(f"{prefix}/{name}: invalid confidence")
            for field in ("payload_param", "versions"):
                if not isinstance(entry.get(field), str) or not entry[field]:
                    errors.append(f"{prefix}/{name}: {field} is required")

    for item in sources:
        prefix = f"source {item.get('id', '<missing>')}"
        if not isinstance(item.get("library"), str) or not item["library"].strip():
            errors.append(f"{prefix}: library is required")
        if not isinstance(item.get("fixed"), bool):
            errors.append(f"{prefix}: fixed must be boolean")
        if not _reference_ok(item.get("reference")):
            errors.append(f"{prefix}: an https reference is required")
        cve = item.get("cve")
        if cve is not None and not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve)):
            errors.append(f"{prefix}: invalid CVE {cve!r}")
        vectors = item.get("vectors")
        if not isinstance(vectors, list) or not vectors or any(v not in _VECTORS for v in vectors):
            errors.append(f"{prefix}: invalid vectors")
            vectors = []
        payloads = item.get("payloads")
        if not isinstance(payloads, list) or not payloads:
            errors.append(f"{prefix}: at least one payload is required")
            continue
        for payload in payloads:
            if not isinstance(payload.get("param"), str) or not payload["param"]:
                errors.append(f"{prefix}: payload param is required")
            if payload.get("vector") not in vectors:
                errors.append(f"{prefix}: payload vector is not declared by the source")

    return errors


def main() -> None:
    errors = validate_catalogs()
    if errors:
        for error in errors:
            print(f"ERROR {error}")
        raise SystemExit(1)
    gadgets = len(_load("gadgets.json"))
    sources = len(_load("pp_sources.json"))
    print(f"OK {gadgets} gadget libraries and {sources} source parsers")


if __name__ == "__main__":
    main()
