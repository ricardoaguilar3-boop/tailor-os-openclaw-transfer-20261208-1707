#!/usr/bin/env python3
"""Create and verify one GitHub draft release by direct response identity.

The create response is the source of release ``id`` and ``upload_url``. No release
listing is used. Failures are recorded and annotated before rollback, with phase,
application code, HTTP status when available, and a sanitized error. Tokens and
Authorization headers are never printed or placed in subprocess arguments.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

TWO_GIB = 2 * 1024 * 1024 * 1024
MAX_ASSETS = 4
TITLE = "TEMPORARY · OpenClaw 2026.9.4 linux/amd64 OCI"
API_VERSION = "2022-11-28"


class ReleaseFailure(RuntimeError):
    def __init__(self, code: str, phase: str, detail: str, *, http_status: int | None = None, exit_code: int = 1):
        super().__init__(detail)
        self.code = code
        self.phase = phase
        self.detail = detail
        self.http_status = http_status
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
    create_confirmed: bool = False
    release_id: int | None = None


def sanitize(text: str) -> str:
    value = text.replace("\x00", "")
    for name in ("GH_TOKEN", "GITHUB_TOKEN"):
        token = os.environ.get(name, "")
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
    return value[:1800] if value else "no response detail"


def annotation_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(condition: bool, code: str, phase: str, detail: str, *, http_status: int | None = None) -> None:
    if not condition:
        raise ReleaseFailure(code, phase, detail, http_status=http_status)


def parse_included_response(stdout: str) -> tuple[int | None, str]:
    """Parse the final HTTP response emitted by ``gh api --include``."""
    lines = stdout.splitlines(keepends=True)
    starts: list[tuple[int, int]] = []
    for index, line in enumerate(lines):
        match = re.match(r"^HTTP/\S+\s+(\d{3})(?:\s|$)", line)
        if match:
            starts.append((index, int(match.group(1))))
    if not starts:
        return None, stdout
    start, status = starts[-1]
    body_start = start + 1
    while body_start < len(lines) and lines[body_start].strip():
        body_start += 1
    if body_start < len(lines):
        body_start += 1
    return status, "".join(lines[body_start:])


def api_request(
    endpoint: str,
    method: str,
    phase: str,
    code: str,
    expected: tuple[int, ...],
    *,
    input_text: str | None = None,
    input_path: pathlib.Path | None = None,
    content_type: str | None = None,
    expect_json: bool = True,
) -> tuple[int, Any]:
    command = [
        "gh", "api", "--include", "--method", method,
        "-H", "Accept: application/vnd.github+json",
        "-H", f"X-GitHub-Api-Version: {API_VERSION}",
    ]
    if content_type:
        command.extend(["-H", f"Content-Type: {content_type}"])
    if input_path is not None:
        command.extend(["--input", str(input_path)])
    elif input_text is not None:
        command.extend(["--input", "-"])
    command.append(endpoint)
    proc = subprocess.run(command, input=input_text, text=True, capture_output=True, check=False)
    status, body = parse_included_response(proc.stdout)
    if proc.returncode != 0 or status not in expected:
        detail = sanitize(body or proc.stderr or proc.stdout)
        if status is None:
            detail = f"http=unknown; {detail}"
        else:
            detail = f"http={status}; {detail}"
        raise ReleaseFailure(code, phase, detail, http_status=status, exit_code=proc.returncode or 1)
    if not expect_json:
        return status, None
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ReleaseFailure(f"{code}_JSON_INVALID", phase, f"http={status}; invalid JSON at byte {exc.pos}", http_status=status) from exc
    return status, data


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
        f"Official image: `{ctx.image}@{ctx.digest}`", "Platform: `linux/amd64`",
        f"Created: `{created}`", f"Delete no later than: `{deadline}`", "",
        "Assets (SHA-256, local size):", "```text",
    ]
    for path in assets:
        lines.append(f"{checksums[path.name]}  {path.name}  {path.stat().st_size} bytes")
    lines.extend(["```", "", "The image was not imported, installed or executed."])
    ctx.notes.parent.mkdir(parents=True, exist_ok=True)
    ctx.notes.write_text("\n".join(lines) + "\n", encoding="utf-8")


def validate_release_shape(release: dict[str, Any], ctx: Context, asset_count: int, phase: str, expected_id: int) -> None:
    require(release.get("id") == expected_id, "GET_RELEASE_ID_MISMATCH", phase, f"observed={release.get('id')!r} expected={expected_id}")
    require(release.get("tag_name") == ctx.tag, "RELEASE_TAG_MISMATCH", phase, f"observed={release.get('tag_name')!r}")
    require(release.get("draft") is True, "RELEASE_NOT_DRAFT", phase, f"draft={release.get('draft')!r}")
    require(release.get("prerelease") is False, "RELEASE_IS_PRERELEASE", phase, f"prerelease={release.get('prerelease')!r}")
    require(release.get("published_at") is None, "RELEASE_ALREADY_PUBLISHED", phase, f"published_at={release.get('published_at')!r}")
    require(release.get("target_commitish") == ctx.target, "RELEASE_TARGET_MISMATCH", phase, f"observed={release.get('target_commitish')!r}")
    assets = release.get("assets")
    require(isinstance(assets, list), "REMOTE_ASSETS_NOT_ARRAY", phase, type(assets).__name__)
    names = [item.get("name") if isinstance(item, dict) else None for item in assets]
    require(len(names) == len(set(names)), "REMOTE_ASSET_NAME_DUPLICATE", phase, repr(names))
    require(len(assets) == asset_count, "REMOTE_ASSET_COUNT_MISMATCH", phase, f"observed={len(assets)} expected={asset_count}")


def diagnostic_record(failure: ReleaseFailure, cleanup: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "tailor-os-ph04-direct-draft-id-diagnostic-v1",
        "status": "FAIL", "code": failure.code, "phase": failure.phase,
        "httpStatus": failure.http_status, "exitCode": failure.exit_code,
        "sanitizedError": sanitize(failure.detail), "cleanup": cleanup,
        "evidenceBeforeRollback": True,
        "recoverableVia": "check-run annotations API",
    }


def persist_diagnostic(ctx: Context, record: dict[str, Any], title: str) -> None:
    ctx.diagnostic_json.parent.mkdir(parents=True, exist_ok=True)
    ctx.diagnostic_json.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    compact = json.dumps(record, sort_keys=True, separators=(",", ":"))
    print(f"::error title={title}::{annotation_escape(compact)}", file=sys.stderr)
    if ctx.step_summary:
        with ctx.step_summary.open("a", encoding="utf-8") as handle:
            handle.write(f"## {title} (sanitized)\n\n```json\n" + json.dumps(record, indent=2, sort_keys=True) + "\n```\n")


def cleanup(ctx: Context) -> dict[str, Any]:
    if not ctx.create_attempted:
        return {"attempted": False, "reason": "release creation was not attempted"}
    if not ctx.create_confirmed:
        return {"attempted": False, "reason": "release creation did not return HTTP 201; no owned resource identity"}
    result: dict[str, Any] = {"attempted": True, "releaseId": ctx.release_id, "releaseDelete": None, "tagDelete": None}
    if ctx.release_id is not None:
        try:
            status, _ = api_request(
                f"repos/{ctx.repo}/releases/{ctx.release_id}", "DELETE", "CLEANUP_RELEASE_BY_ID",
                "CLEANUP_RELEASE_DELETE_FAILED", (204,), expect_json=False,
            )
            result["releaseDelete"] = {"httpStatus": status, "status": "PASS"}
        except ReleaseFailure as failure:
            result["releaseDelete"] = {"httpStatus": failure.http_status, "status": "FAIL", "sanitizedError": sanitize(failure.detail)}
    else:
        proc = subprocess.run(
            ["gh", "release", "delete", ctx.tag, "--repo", ctx.repo, "--cleanup-tag", "-y"],
            text=True, capture_output=True, check=False,
        )
        result["releaseDelete"] = {
            "fallbackByTag": True, "exitCode": proc.returncode,
            "status": "PASS" if proc.returncode == 0 else "FAIL",
            "sanitizedError": sanitize(proc.stderr) if proc.returncode else "",
        }
    encoded_tag = urllib.parse.quote(ctx.tag, safe="")
    try:
        status, _ = api_request(
            f"repos/{ctx.repo}/git/refs/tags/{encoded_tag}", "DELETE", "CLEANUP_TAG_REF",
            "CLEANUP_TAG_DELETE_FAILED", (204, 404), expect_json=False,
        )
        result["tagDelete"] = {"httpStatus": status, "status": "PASS"}
    except ReleaseFailure as failure:
        result["tagDelete"] = {"httpStatus": failure.http_status, "status": "FAIL", "sanitizedError": sanitize(failure.detail)}
    return result


def execute(ctx: Context) -> dict[str, Any]:
    assets = read_assets(ctx)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    created = now.isoformat().replace("+00:00", "Z")
    deadline = (now + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    write_notes(ctx, assets, created, deadline)

    payload = {
        "tag_name": ctx.tag, "target_commitish": ctx.target, "name": TITLE,
        "body": ctx.notes.read_text(encoding="utf-8"), "draft": True, "prerelease": False,
    }
    ctx.create_attempted = True
    status, created_release = api_request(
        f"repos/{ctx.repo}/releases", "POST", "CREATE_DRAFT_BY_API", "CREATE_RELEASE_HTTP_STATUS", (201,),
        input_text=json.dumps(payload, sort_keys=True, separators=(",", ":")),
    )
    ctx.create_confirmed = True
    require(isinstance(created_release, dict), "CREATE_RESPONSE_NOT_OBJECT", "VALIDATE_CREATE_RESPONSE", type(created_release).__name__, http_status=status)
    release_id = created_release.get("id")
    require(isinstance(release_id, int) and release_id > 0, "CREATE_RESPONSE_ID_MISSING", "VALIDATE_CREATE_RESPONSE", f"id={release_id!r}", http_status=status)
    ctx.release_id = release_id
    upload_url = created_release.get("upload_url")
    require(isinstance(upload_url, str) and upload_url, "CREATE_RESPONSE_UPLOAD_URL_MISSING", "VALIDATE_CREATE_RESPONSE", repr(upload_url), http_status=status)
    upload_base = upload_url.split("{", 1)[0]
    parsed = urllib.parse.urlparse(upload_base)
    require(parsed.scheme == "https" and parsed.hostname == "uploads.github.com", "CREATE_RESPONSE_UPLOAD_URL_INVALID", "VALIDATE_CREATE_RESPONSE", sanitize(upload_base), http_status=status)
    validate_release_shape(created_release, ctx, 0, "VALIDATE_CREATE_RESPONSE", release_id)

    _, empty_release = api_request(
        f"repos/{ctx.repo}/releases/{release_id}", "GET", "GET_CREATED_DRAFT_BY_ID", "GET_RELEASE_HTTP_STATUS", (200,),
    )
    require(isinstance(empty_release, dict), "GET_RELEASE_NOT_OBJECT", "GET_CREATED_DRAFT_BY_ID", type(empty_release).__name__, http_status=200)
    validate_release_shape(empty_release, ctx, 0, "GET_CREATED_DRAFT_BY_ID", release_id)

    uploaded: list[dict[str, Any]] = []
    for index, asset in enumerate(assets, start=1):
        endpoint = upload_base + "?" + urllib.parse.urlencode({"name": asset.name})
        upload_status, uploaded_asset = api_request(
            endpoint, "POST", f"UPLOAD_ASSET_{index}_BY_CREATE_URL", "ASSET_UPLOAD_HTTP_STATUS", (201,),
            input_path=asset, content_type="application/octet-stream",
        )
        require(isinstance(uploaded_asset, dict), "UPLOAD_RESPONSE_NOT_OBJECT", f"UPLOAD_ASSET_{index}_BY_CREATE_URL", type(uploaded_asset).__name__, http_status=upload_status)
        require(uploaded_asset.get("name") == asset.name, "UPLOAD_RESPONSE_NAME_MISMATCH", f"UPLOAD_ASSET_{index}_BY_CREATE_URL", repr(uploaded_asset.get("name")), http_status=upload_status)
        uploaded.append(uploaded_asset)

    _, release = api_request(
        f"repos/{ctx.repo}/releases/{release_id}", "GET", "GET_FINAL_DRAFT_BY_ID", "GET_FINAL_RELEASE_HTTP_STATUS", (200,),
    )
    require(isinstance(release, dict), "GET_FINAL_RELEASE_NOT_OBJECT", "GET_FINAL_DRAFT_BY_ID", type(release).__name__, http_status=200)
    validate_release_shape(release, ctx, len(assets), "VERIFY_FINAL_DRAFT", release_id)

    remote_assets = release["assets"]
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
        proc = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", url], text=True, capture_output=True, check=False)
        require(proc.returncode == 0, "ANONYMOUS_PROBE_FAILED", "VERIFY_ANONYMOUS_DENIAL", sanitize(proc.stderr), http_status=None)
        anon_status = int(proc.stdout.strip()) if proc.stdout.strip().isdigit() else None
        require(anon_status in {302, 403, 404}, "DRAFT_ASSET_ANONYMOUSLY_ACCESSIBLE", "VERIFY_ANONYMOUS_DENIAL", f"http={anon_status}", http_status=anon_status)

    url = release.get("html_url")
    require(isinstance(url, str) and url.startswith("https://github.com/"), "RELEASE_URL_INVALID", "VERIFY_FINAL_DRAFT", repr(url))
    result = {
        "schema": "tailor-os-ph04-final-delivery-v3", "status": "PASS", "draft": True,
        "publishedAt": None, "url": url, "createdUtc": created, "deleteNoLaterThanUtc": deadline,
        "releaseId": release_id, "createHttpStatus": 201, "targetCommitish": ctx.target,
        "assets": [{key: item.get(key) for key in ("name", "size", "digest", "id")} for item in remote_assets],
    }
    ctx.final_json.parent.mkdir(parents=True, exist_ok=True)
    ctx.final_json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if ctx.output_file:
        with ctx.output_file.open("a", encoding="utf-8") as handle:
            handle.write(f"url={url}\ndeadline={deadline}\nrelease_id={release_id}\n")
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
            record = diagnostic_record(failure, {"attempted": False})
            fallback.parent.mkdir(parents=True, exist_ok=True)
            fallback.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"::error title=PH04_DIRECT_DRAFT_ID_FAILURE::{annotation_escape(json.dumps(record, sort_keys=True, separators=(',', ':')))}", file=sys.stderr)
        else:
            pre_cleanup = diagnostic_record(failure, {"attempted": False, "status": "PENDING"})
            persist_diagnostic(ctx, pre_cleanup, "PH04_DIRECT_DRAFT_ID_FAILURE")
            cleanup_result = cleanup(ctx)
            final_record = diagnostic_record(failure, cleanup_result)
            ctx.diagnostic_json.write_text(json.dumps(final_record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            compact = json.dumps({"schema": final_record["schema"], "code": failure.code, "cleanup": cleanup_result}, sort_keys=True, separators=(",", ":"))
            print(f"::notice title=PH04_DIRECT_DRAFT_ID_CLEANUP::{annotation_escape(compact)}", file=sys.stderr)
        return failure.exit_code if 1 <= failure.exit_code <= 125 else 1
    except Exception as exc:
        failure = ReleaseFailure("UNEXPECTED_LOCAL_EXCEPTION", "UNEXPECTED", sanitize(str(exc)))
        if ctx is not None:
            persist_diagnostic(ctx, diagnostic_record(failure, {"attempted": False, "status": "PENDING"}), "PH04_DIRECT_DRAFT_ID_FAILURE")
            final_record = diagnostic_record(failure, cleanup(ctx))
            ctx.diagnostic_json.write_text(json.dumps(final_record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            print(f"::error title=PH04_DIRECT_DRAFT_ID_FAILURE::{annotation_escape(sanitize(str(exc)))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
