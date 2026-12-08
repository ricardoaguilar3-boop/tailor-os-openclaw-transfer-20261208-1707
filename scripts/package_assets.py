#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sys

TWO_GIB = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_ASSET_BYTES = TWO_GIB - 1  # GitHub requires each release asset to be strictly below 2 GiB.
DEFAULT_MAX_PARTS = 4


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package(archive, delivery, max_asset_bytes, max_parts):
    if max_asset_bytes < 1 or max_parts < 1:
        raise ValueError("limits must be positive")
    if not archive.is_file():
        raise ValueError(f"archive missing: {archive}")
    delivery.mkdir(parents=True, exist_ok=True)
    if any(delivery.iterdir()):
        raise ValueError(f"delivery directory must be empty: {delivery}")

    total = archive.stat().st_size
    if total > max_asset_bytes * max_parts:
        raise ValueError(
            f"archive is {total} bytes; maximum is {max_asset_bytes * max_parts} bytes "
            f"({max_parts} parts of at most {max_asset_bytes} bytes)"
        )

    files = []
    if total <= max_asset_bytes:
        target = delivery / archive.name
        os.replace(archive, target)
        files.append(target)
    else:
        with archive.open("rb") as source:
            index = 1
            while True:
                chunk = source.read(max_asset_bytes)
                if not chunk:
                    break
                target = delivery / f"{archive.name}.part-{index:02d}"
                target.write_bytes(chunk)
                files.append(target)
                index += 1
        archive.unlink()

    if not 1 <= len(files) <= max_parts:
        raise ValueError(f"invalid part count: {len(files)}")
    assets = []
    for path in files:
        size = path.stat().st_size
        if size > max_asset_bytes or size >= TWO_GIB:
            raise ValueError(f"asset exceeds strict limit: {path.name} ({size} bytes)")
        assets.append({"name": path.name, "size": size, "sha256": sha256_file(path)})
    if sum(item["size"] for item in assets) != total:
        raise ValueError("packaged byte total differs from source archive")
    return {"schema": "tailor-os-release-assets-v1", "status": "PASS", "sourceBytes": total, "assetCount": len(assets), "assets": assets}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True)
    parser.add_argument("--delivery-dir", required=True)
    parser.add_argument("--checksums", required=True)
    parser.add_argument("--json-out", required=True)
    parser.add_argument("--max-asset-bytes", type=int, default=DEFAULT_MAX_ASSET_BYTES)
    parser.add_argument("--max-parts", type=int, default=DEFAULT_MAX_PARTS)
    args = parser.parse_args()
    try:
        result = package(
            pathlib.Path(args.archive), pathlib.Path(args.delivery_dir),
            args.max_asset_bytes, args.max_parts,
        )
    except (OSError, ValueError) as exc:
        print(f"package_assets: {exc}", file=sys.stderr)
        return 2

    delivery = pathlib.Path(args.delivery_dir)
    checksum_lines = [f"{item['sha256']}  {delivery / item['name']}" for item in result["assets"]]
    pathlib.Path(args.checksums).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    pathlib.Path(args.json_out).write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
