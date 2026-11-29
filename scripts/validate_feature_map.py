#!/usr/bin/env python3
"""Validate a project's user-facing feature-map.json and emit structured JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
REQUIRED_FIELDS = (
    "id",
    "user_name",
    "entry_point",
    "selectors_or_anchors",
    "key_invariants",
    "verify_command",
)


def validate_feature_map(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {"status": "error", "errors": [f"File not found: {path}"]}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {"status": "error", "errors": [f"Invalid JSON: {exc}"]}

    errors: list[str] = []
    if not isinstance(data, dict):
        return {"status": "error", "errors": ["Root JSON value must be an object"]}

    features = data.get("features")
    if not isinstance(features, list) or not features:
        return {"status": "error", "errors": ["'features' must be a non-empty list"]}

    seen_ids: set[str] = set()
    for idx, feat in enumerate(features):
        prefix = f"features[{idx}]"
        if not isinstance(feat, dict):
            errors.append(f"{prefix}: must be an object")
            continue

        for field in REQUIRED_FIELDS:
            val = feat.get(field)
            if val is None or val == "" or val == []:
                errors.append(f"{prefix}: missing or empty required field '{field}'")

        fid = feat.get("id")
        if isinstance(fid, str):
            if not ID_RE.match(fid):
                errors.append(
                    f"{prefix}: id '{fid}' must be kebab-case (a-z, 0-9, hyphens)"
                )
            if fid in seen_ids:
                errors.append(f"{prefix}: duplicate feature id '{fid}'")
            seen_ids.add(fid)

        for list_field in ("selectors_or_anchors", "key_invariants"):
            val = feat.get(list_field)
            if val is not None and (
                not isinstance(val, list)
                or not all(isinstance(x, str) and x.strip() for x in val)
            ):
                errors.append(
                    f"{prefix}: '{list_field}' must be a list of non-empty strings"
                )

    return {
        "status": "ok" if not errors else "error",
        "file": str(path),
        "feature_count": len(features),
        "error_count": len(errors),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate a runtime verification feature-map.json file."
    )
    parser.add_argument("--file", required=True, help="Path to feature-map.json")
    args = parser.parse_args()

    result = validate_feature_map(Path(args.file).resolve())
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
