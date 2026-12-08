#!/usr/bin/env python3
import argparse
import json
import pathlib
import re
import sys

PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github_pat": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "github_fine_grained_pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bearer_value": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}\b", re.I),
    "assigned_password": re.compile(r"(?i)\b(?:password|passwd|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    "spanish_id": re.compile(r"\b(?:[0-9]{8}[A-Z]|[XYZ][0-9]{7}[A-Z])\b"),
}
PHONE = re.compile(r"(?<![A-Za-z0-9])(?:(?:\+|00)34[ .-]?)?[6789](?:[ .-]?\d){8}(?![A-Za-z0-9])")
TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".json", ".txt", ".py", ".sh"}
SKIP_PARTS = {".git", "__pycache__"}
PHONE_LABELS = re.compile(r"(?i)(?:phone|mobile|telephone|tel[eé]fono|m[oó]vil|contacto)\s*[\"']?\s*[:=]")
METADATA_LABELS = re.compile(
    r"(?i)(?:size|bytes?|content[_ -]?length|length|offset|position|job[_ -]?id|run[_ -]?id|asset[_ -]?id|"
    r"release[_ -]?id|database[_ -]?id|timestamp|epoch|count|total)\s*[\"']?\s*[:=]"
)
JSON_KEY = re.compile(r"[\"']([^\"']+)[\"']\s*:\s*[\"']?\s*$")
PHONE_KEYS = {"phone", "mobile", "telephone", "tel", "telefono", "teléfono", "movil", "móvil", "contact"}
METADATA_KEYS = {
    "size", "bytes", "byte", "contentlength", "content_length", "length", "offset", "position",
    "id", "job_id", "run_id", "asset_id", "release_id", "database_id", "timestamp", "epoch", "count", "total",
}


def line_bounds(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end < 0:
        end = len(text)
    return start, end


def phone_is_metadata(text, match, suffix):
    raw = match.group(0)
    compact = re.sub(r"[ .-]", "", raw)
    if compact.startswith("+34") or compact.startswith("0034"):
        return False

    start, end = line_bounds(text, match.start())
    line = text[start:end]
    before = text[start:match.start()]
    after = text[match.end():end]
    if PHONE_LABELS.search(before):
        return False
    if re.match(r"(?i)^\s*(?:bytes?|octets?)\b", after):
        return True
    if METADATA_LABELS.search(before):
        return True

    if suffix == ".json":
        key_match = JSON_KEY.search(before)
        key = key_match.group(1).lower() if key_match else ""
        if key in PHONE_KEYS:
            return False
        if key in METADATA_KEYS:
            return True
        if key == "value":
            object_start = text.rfind("{", max(0, start - 500), start)
            context = text[object_start:start] if object_start >= 0 else text[max(0, start - 500):start]
            if re.search(r"(?i)[\"']name[\"']\s*:\s*[\"'](?:size|bytes?|content[_ -]?length)[\"']", context):
                return True
        # Unquoted JSON numbers are machine values unless their key declares contact data.
        if re.match(r"\s*[,}\]]", after) and not re.search(r"[\"']\s*$", before):
            return True
    return False


def candidates_for(root):
    if root.is_file():
        return [root]
    return sorted(
        path for path in root.rglob("*")
        if path.is_file() and not any(part in SKIP_PARTS for part in path.parts)
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--json-out")
    args = parser.parse_args()

    findings = []
    files = []
    seen = set()
    for raw in args.paths:
        root = pathlib.Path(raw)
        for path in candidates_for(root):
            identity = path.resolve()
            if identity in seen or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            seen.add(identity)
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            files.append(str(path))
            for name, rx in PATTERNS.items():
                for match in rx.finditer(text):
                    findings.append({"file": str(path), "pattern": name, "line": text.count("\n", 0, match.start()) + 1})
            for match in PHONE.finditer(text):
                if not phone_is_metadata(text, match, path.suffix.lower()):
                    findings.append({"file": str(path), "pattern": "phone", "line": text.count("\n", 0, match.start()) + 1})

    findings.sort(key=lambda item: (item["file"], item["line"], item["pattern"]))
    report = {
        "schema": "tailor-os-dlp-v2",
        "status": "PASS" if not findings else "FAIL",
        "filesScanned": len(files),
        "findings": findings,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        pathlib.Path(args.json_out).write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if not findings else 2


if __name__ == "__main__":
    sys.exit(main())
