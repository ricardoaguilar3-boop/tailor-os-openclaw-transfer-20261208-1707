#!/usr/bin/env python3
"""Create, upload and independently verify one GitHub draft release.

Fail-closed diagnostics are emitted as a GitHub Actions error annotation, which is
recoverable through the check-run annotations API even when signed job logs are
unavailable. The script never prints tokens or authorization headers.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

TWO_GIB = 2 * 1024 * 1024 * 1024
MAX_ASSETS = 4
TITLE = "TEMPORARY · OpenClaw 2026.9.4 linux/amd64 OCI"


class ReleaseFailure(RuntimeError):
    def __init__(self, code: str, phase: str, detail: str, exit_code: int = 1):
        super().__init__(detail)
        self.code = code
        self.phase = phase
        self.detail = detail
        self.exit_code = exit_code


@dataclass
class Context:
    repo: str
    tag: str
    target: str
    image: str
    digest: str
    delivery_dir: pathlib.Path
    checksums: pathlib.Path
    notes: pathlib.Path
    final_json: pathlib.Path
    diagnostic_json: pathlib.Path
    step_summary: pathlib.Path | None
    output_file: pathlib.Path | None
    create_attempted: bool = False


def sanitize(text: str) -> str:
    value = text.replace("\x00", "")
    token = os.environ.get("GH_TOKEN", "")
    if token:
        value = value.replace(token, "[REDACTED_TOKEN]")
    patterns = [
        (r"(?i)(authorization\s*:\s*)(?:bearer|token)\s+\S+", r"\1[REDACTED]"),
        (r"\bgithub_pat_[A-Za-z0-9_]+\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"\bgh[pousr]_[A-Za-z0-9_]+\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"(https?://[^\s/@:]+):[^\s/@]+@", r"\1:[REDACTED]@"),
    ]
    for pattern, replacement in patterns:
        value = re.sub(pattern, replacement, value)
    value = " ".join(value.split())
    return value[:1800] if value else "no stderr returned"


def annotation_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def run(command: list[str], phase: str, code: str, *, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(command, text=True, capture_output=True, check=False)
    if proc.returncode not in ok:
        detail = sanitize(proc.stderr or proc.stdout)
        raise ReleaseFailure(code, phase, detail, proc.returncode)
    return proc


def load_json(raw: str, phase: str, code: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReleaseFailure(code, phase, f"invalid JSON at byte {exc.pos}") from exc


def require(condition: bool, code: str, phase: str, detail: str) -> None:
    if not condition:
        raise ReleaseFailure(code, phase, detail)


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_assets(ctx: Context) -> list[pathlib.Path]:
    phase = "LOCAL_ASSET_PREFLIGHT"
    require(ctx.delivery_dir.is_dir(), "DELIVERY_DIR_MISSING", phase, str(ctx.delivery_dir))
    assets = sorted(path for path in ctx.delivery_dir.iterdir() if path.is_file())
    require(bool(assets), "ASSET_SET_EMPTY", phase, "delivery directory contains no files")
    require(len(assets) <= MAX_ASSETS, "ASSET_COUNT_EXCEEDED", phase, f"count={len(assets)} max={MAX_ASSETS}")
    require(ctx.checksums.is_file(), "CHECKSUM_FILE_MISSING", phase, str(ctx.checksums))
    expected: dict[str, str] = {}
    for number, line in enumerate(ctx.checksums.read_text(encoding="utf-8").splitlines(), start=1):
        parts = line.split("  ", 1)
        require(len(parts) == 2, "CHECKSUM_LINE_INVALID", phase, f"line={number}")
        digest, raw_path = parts
        name = pathlib.Path(raw_path).name
        require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "CHECKSUM_DIGEST_INVALID", phase, f"line={number}")
        require(name not in expected, "CHECKSUM_NAME_DUPLICATE", phase, name)
        expected[name] = digest
    names = [path.name for path in assets]
    require(len(names) == len(set(names)), "ASSET_NAME_DUPLICATE", phase, "duplicate basename")
    require(set(names) == set(expected), "CHECKSUM_SET_MISMATCH", phase, f"assets={names} checksums={sorted(expected)}")
    for path in assets:
        size = path.stat().st_size
        require(size > 0, "ASSET_EMPTY", phase, path.name)
        require(size < TWO_GIB, "ASSET_SIZE_LIMIT", phase, f"{path.name} size={size} limit<{TWO_GIB}")
        require(sha256(path) == expected[path.name], "ASSET_LOCAL_DIGEST_MISMATCH", phase, path.name)
    return assets


def write_notes(ctx: Context, assets: list[pathlib.Path], created: str, deadline: str) -> None:
    checksums: dict[str, str] = {}
    for line in ctx.checksums.read_text(encoding="utf-8").splitlines():
        digest, raw_path = line.split("  ", 1)
        checksums[pathlib.Path(raw_path).name] = digest
    lines = [
        "# TEMPORARY DRAFT · NEVER PUBLISH", "",
        f"Official image: `{ctx.image}@{ctx.digest}`",
        "Platform: `linux/amd64`",
        f"Created: `{created}`",
        f"Delete no later than: `{deadline}`", "",
        "Assets (SHA-256, local size):", "```text",
    ]
    for path in assets:
        lines.append(f"{checksums[path.name]}  {path.name}  {path.stat().st_size} bytes")
    lines.extend(["```", "", "The image was not imported, installed or executed."])
    ctx.notes.parent.mkdir(parents=True, exist_ok=True)
    ctx.notes.write_text("\n".join(lines) + "\n", encoding="utf-8")


def release_list(ctx: Context) -> list[dict[str, Any]]:
    proc = run(
        ["gh", "api", f"repos/{ctx.repo}/releases?per_page=100"],
        "DISCOVER_DRAFT_BY_LIST", "RELEASE_LIST_API_FAILED",
    )
    data = load_json(proc.stdout, "DISCOVER_DRAFT_BY_LIST", "RELEASE_LIST_JSON_INVALID")
    require(isinstance(data, list), "RELEASE_LIST_NOT_ARRAY", "DISCOVER_DRAFT_BY_LIST", type(data).__name__)
    return data


def validate_release_shape(release: dict[str, Any], ctx: Context, asset_count: int, phase: str) -> None:
    require(release.get("tag_name") == ctx.tag, "RELEASE_TAG_MISMATCH", phase, f"observed={release.get('tag_name')!r}")
    require(release.get("draft") is True, "RELEASE_NOT_DRAFT", phase, f"draft={release.get('draft')!r}")
    require(release.get("prerelease") is False, "RELEASE_IS_PRERELEASE", phase, f"prerelease={release.get('prerelease')!r}")
    require(release.get("published_at") is None, "RELEASE_ALREADY_PUBLISHED", phase, f"published_at={release.get('published_at')!r}")
    require(release.get("target_commitish") == ctx.target, "RELEASE_TARGET_MISMATCH", phase, f"observed={release.get('target_commitish')!r}")
    require(isinstance(release.get("id"), int), "RELEASE_ID_INVALID", phase, f"id={release.get('id')!r}")
    assets = release.get("assets")
    require(isinstance(assets, list), "REMOTE_ASSETS_NOT_ARRAY", phase, type(assets).__name__)
    names = [item.get("name") if isinstance(item, dict) else None for item in assets]
    require(len(names) == len(set(names)), "REMOTE_ASSET_NAME_DUPLICATE", phase, repr(names))
    require(len(assets) == asset_count, "REMOTE_ASSET_COUNT_MISMATCH", phase, f"observed={len(assets)} expected={asset_count}")


def emit_failure(ctx: Context, failure: ReleaseFailure, cleanup: dict[str, Any]) -> None:
    record = {
        "schema": "tailor-os-ph04-draft-release-diagnostic-v1",
        "status": "FAIL",
        "code": failure.code,
        "phase": failure.phase,
        "exitCode": failure.exit_code,
        "sanitizedError": sanitize(failure.detail),
        "cleanup": cleanup,
        "recoverableVia": "check-run annotations API",
    }
    ctx.diagnostic_json.parent.mkdir(parents=True, exist_ok=True)
    ctx.diagnostic_json.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = json.dumps(record, sort_keys=True, separators=(",", ":"))
    print(f"::error title=PH04_DRAFT_RELEASE_FAILURE::{annotation_escape(summary)}", file=sys.stderr)
    if ctx.step_summary:
        with ctx.step_summary.open("a", encoding="utf-8") as handle:
            handle.write("## PH-04 draft release failure (sanitized)\n\n```json\n" + json.dumps(record, indent=2, sort_keys=True) + "\n```\n")


def cleanup(ctx: Context) -> dict[str, Any]:
    if not ctx.create_attempted:
        return {"attempted": False, "reason": "release creation was not attempted"}
    proc = subprocess.run(
        ["gh", "release", "delete", ctx.tag, "--repo", ctx.repo, "--cleanup-tag", "-y"],
        text=True, capture_output=True, check=False,
    )
    return {
        "attempted": True,
        "exitCode": proc.returncode,
        "sanitizedError": sanitize(proc.stderr) if proc.returncode else "",
    }


def execute(ctx: Context) -> dict[str, Any]:
    assets = read_assets(ctx)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    created = now.isoformat().replace("+00:00", "Z")
    deadline = (now + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    write_notes(ctx, assets, created, deadline)

    before = [item for item in release_list(ctx) if item.get("tag_name") == ctx.tag]
    require(not before, "RELEASE_PREEXISTS", "REMOTE_PREFLIGHT", f"matching={len(before)}")

    ctx.create_attempted = True
    run(
        ["gh", "release", "create", ctx.tag, "--repo", ctx.repo, "--draft", "--target", ctx.target,
         "--title", TITLE, "--notes-file", str(ctx.notes)],
        "CREATE_EMPTY_DRAFT", "GH_RELEASE_CREATE_FAILED",
    )

    matches = [item for item in release_list(ctx) if item.get("tag_name") == ctx.tag]
    require(len(matches) == 1, "DRAFT_DISCOVERY_CARDINALITY", "DISCOVER_DRAFT_BY_LIST", f"matching={len(matches)}")
    created_release = matches[0]
    validate_release_shape(created_release, ctx, 0, "VERIFY_EMPTY_DRAFT")
    release_id = created_release["id"]

    for index, asset in enumerate(assets, start=1):
        run(
            ["gh", "release", "upload", ctx.tag, str(asset), "--repo", ctx.repo],
            f"UPLOAD_ASSET_{index}", "GH_RELEASE_UPLOAD_FAILED",
        )

    proc = run(
        ["gh", "api", f"repos/{ctx.repo}/releases/{release_id}"],
        "FETCH_RELEASE_BY_ID", "RELEASE_BY_ID_API_FAILED",
    )
    release = load_json(proc.stdout, "FETCH_RELEASE_BY_ID", "RELEASE_BY_ID_JSON_INVALID")
    require(isinstance(release, dict), "RELEASE_BY_ID_NOT_OBJECT", "FETCH_RELEASE_BY_ID", type(release).__name__)
    validate_release_shape(release, ctx, len(assets), "VERIFY_FINAL_DRAFT")

    remote_assets = release["assets"]
    names = [item.get("name") for item in remote_assets]
    require(len(names) == len(set(names)), "REMOTE_ASSET_NAME_DUPLICATE", "VERIFY_FINAL_DRAFT", repr(names))
    by_name = {item.get("name"): item for item in remote_assets}
    for asset in assets:
        remote = by_name.get(asset.name)
        require(isinstance(remote, dict), "REMOTE_ASSET_MISSING", "VERIFY_FINAL_DRAFT", asset.name)
        require(remote.get("size") == asset.stat().st_size, "REMOTE_ASSET_SIZE_MISMATCH", "VERIFY_FINAL_DRAFT", asset.name)
        digest = remote.get("digest")
        require(isinstance(digest, str) and digest, "REMOTE_ASSET_DIGEST_MISSING", "VERIFY_FINAL_DRAFT", asset.name)
        require(digest == f"sha256:{sha256(asset)}", "REMOTE_ASSET_DIGEST_MISMATCH", "VERIFY_FINAL_DRAFT", asset.name)
        url = remote.get("browser_download_url")
        require(isinstance(url, str) and url.startswith("https://github.com/"), "REMOTE_ASSET_URL_INVALID", "VERIFY_FINAL_DRAFT", asset.name)
        anon = run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", url], "VERIFY_ANONYMOUS_DENIAL", "ANONYMOUS_PROBE_FAILED")
        code = anon.stdout.strip()
        require(code in {"302", "403", "404"}, "DRAFT_ASSET_ANONYMOUSLY_ACCESSIBLE", "VERIFY_ANONYMOUS_DENIAL", f"http={code}")

    url = release.get("html_url")
    require(isinstance(url, str) and url.startswith("https://github.com/"), "RELEASE_URL_INVALID", "VERIFY_FINAL_DRAFT", repr(url))
    result = {
        "schema": "tailor-os-ph04-final-delivery-v2",
        "status": "PASS",
        "draft": True,
        "publishedAt": None,
        "url": url,
        "createdUtc": created,
        "deleteNoLaterThanUtc": deadline,
        "releaseId": release_id,
        "targetCommitish": ctx.target,
        "assets": [{key: item.get(key) for key in ("name", "size", "digest", "id")} for item in remote_assets],
    }
    ctx.final_json.parent.mkdir(parents=True, exist_ok=True)
    ctx.final_json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if ctx.output_file:
        with ctx.output_file.open("a", encoding="utf-8") as handle:
            handle.write(f"url={url}\ndeadline={deadline}\n")
    return result


def context_from_env() -> Context:
    def required(name: str) -> str:
        value = os.environ.get(name, "")
        if not value:
            raise ReleaseFailure("REQUIRED_ENV_MISSING", "LOCAL_PREFLIGHT", name)
        return value

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    output = os.environ.get("GITHUB_OUTPUT")
    return Context(
        repo=required("GITHUB_REPOSITORY"), tag=required("RELEASE_TAG"), target=required("GITHUB_SHA"),
        image=required("IMAGE_REPOSITORY"), digest=required("INDEX_DIGEST"),
        delivery_dir=pathlib.Path(os.environ.get("DELIVERY_DIR", "work/delivery")),
        checksums=pathlib.Path(os.environ.get("ASSET_CHECKSUMS", "work/ASSET_SHA256SUMS")),
        notes=pathlib.Path(os.environ.get("RELEASE_NOTES", "work/RELEASE_NOTES.md")),
        final_json=pathlib.Path(os.environ.get("FINAL_DELIVERY", "work/FINAL_DELIVERY.json")),
        diagnostic_json=pathlib.Path(os.environ.get("RELEASE_DIAGNOSTIC", "work/DRAFT_RELEASE_DIAGNOSTIC.json")),
        step_summary=pathlib.Path(summary) if summary else None,
        output_file=pathlib.Path(output) if output else None,
    )


def main() -> int:
    ctx: Context | None = None
    try:
        ctx = context_from_env()
        execute(ctx)
        return 0
    except ReleaseFailure as failure:
        if ctx is None:
            fallback = pathlib.Path(os.environ.get("RELEASE_DIAGNOSTIC", "work/DRAFT_RELEASE_DIAGNOSTIC.json"))
            record = {"schema": "tailor-os-ph04-draft-release-diagnostic-v1", "status": "FAIL", "code": failure.code, "phase": failure.phase, "exitCode": failure.exit_code, "sanitizedError": sanitize(failure.detail), "cleanup": {"attempted": False}, "recoverableVia": "check-run annotations API"}
            fallback.parent.mkdir(parents=True, exist_ok=True)
            fallback.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"::error title=PH04_DRAFT_RELEASE_FAILURE::{annotation_escape(json.dumps(record, sort_keys=True, separators=(',', ':')))}", file=sys.stderr)
        else:
            emit_failure(ctx, failure, cleanup(ctx))
        return failure.exit_code if 1 <= failure.exit_code <= 125 else 1
    except Exception as exc:
        failure = ReleaseFailure("UNEXPECTED_LOCAL_EXCEPTION", "UNEXPECTED", sanitize(str(exc)))
        if ctx is not None:
            emit_failure(ctx, failure, cleanup(ctx))
        else:
            print(f"::error title=PH04_DRAFT_RELEASE_FAILURE::{annotation_escape(sanitize(str(exc)))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
