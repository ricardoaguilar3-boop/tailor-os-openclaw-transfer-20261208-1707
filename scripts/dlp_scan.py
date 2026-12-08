#!/usr/bin/env python3
import argparse, json, pathlib, re, sys

PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github_pat": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "github_fine_grained_pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bearer_value": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}\b", re.I),
    "assigned_password": re.compile(r"(?i)\b(?:password|passwd|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    "spanish_id": re.compile(r"\b(?:[0-9]{8}[A-Z]|[XYZ][0-9]{7}[A-Z])\b"),
    "phone": re.compile(r"(?<![A-Za-z0-9])(?:\+34\s*)?(?:[6789]\d{8})(?![A-Za-z0-9])"),
}
TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".json", ".txt", ".py", ".sh"}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("paths", nargs="+")
    p.add_argument("--json-out")
    a = p.parse_args()
    findings = []
    files = []
    for raw in a.paths:
        root = pathlib.Path(raw)
        candidates = [root] if root.is_file() else sorted(x for x in root.rglob("*") if x.is_file())
        for path in candidates:
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            files.append(str(path))
            for name, rx in PATTERNS.items():
                for match in rx.finditer(text):
                    findings.append({"file": str(path), "pattern": name, "line": text.count("\n", 0, match.start()) + 1})
    report = {"schema": "tailor-os-dlp-v1", "status": "PASS" if not findings else "FAIL", "filesScanned": len(files), "findings": findings}
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if a.json_out:
        pathlib.Path(a.json_out).write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if not findings else 2
if __name__ == "__main__":
    sys.exit(main())
