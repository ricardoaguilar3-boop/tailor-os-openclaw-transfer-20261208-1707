#!/usr/bin/env python3
import argparse, hashlib, json, os, pathlib, shutil, tarfile, tempfile, uuid

TARGET_VERSION = "2026.9.4"
SOURCE_REPO = "https://github.com/openclaw/openclaw"

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def safe_extract(archive, dest):
    root = pathlib.Path(dest).resolve()
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            target = (root / member.name).resolve()
            if root != target and root not in target.parents:
                raise SystemExit(f"unsafe archive member: {member.name}")
            if member.issym() or member.islnk() or member.isdev():
                raise SystemExit(f"unsupported archive member: {member.name}")
        tf.extractall(root, filter="data")

def descriptor_blob(root, desc):
    digest = desc["digest"]
    algo, value = digest.split(":", 1)
    if algo != "sha256":
        raise SystemExit(f"unsupported digest: {digest}")
    path = pathlib.Path(root) / "blobs" / algo / value
    if not path.is_file() or sha256_file(path) != value:
        raise SystemExit(f"missing or mismatched blob: {digest}")
    if path.stat().st_size != desc["size"]:
        raise SystemExit(f"size mismatch: {digest}")
    return path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--archive", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--index-digest", required=True)
    p.add_argument("--manifest-digest", required=True)
    a = p.parse_args()
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        safe_extract(a.archive, td)
        index_path = pathlib.Path(td) / "index.json"
        layout_path = pathlib.Path(td) / "oci-layout"
        if load_json(layout_path).get("imageLayoutVersion") != "1.0.0":
            raise SystemExit("OCI layout version mismatch")
        index = load_json(index_path)
        manifests = index.get("manifests", [])
        if len(manifests) != 1:
            raise SystemExit("OCI archive must contain exactly one manifest")
        manifest_desc = manifests[0]
        if manifest_desc.get("digest") != a.manifest_digest:
            raise SystemExit("selected manifest digest mismatch")
        manifest_path = descriptor_blob(td, manifest_desc)
        manifest = load_json(manifest_path)
        config_path = descriptor_blob(td, manifest["config"])
        config = load_json(config_path)
        if config.get("os") != "linux" or config.get("architecture") != "amd64":
            raise SystemExit("platform mismatch in image config")
        labels = config.get("config", {}).get("Labels", {}) or {}
        version = labels.get("org.opencontainers.image.version", "")
        source = labels.get("org.opencontainers.image.source", "")
        revision = labels.get("org.opencontainers.image.revision", "")
        if TARGET_VERSION not in version:
            raise SystemExit(f"version label mismatch: {version}")
        if source.rstrip("/") != SOURCE_REPO:
            raise SystemExit(f"source label mismatch: {source}")
        if len(revision) != 40 or any(c not in "0123456789abcdef" for c in revision.lower()):
            raise SystemExit("source revision label is not a full Git commit")
        for layer in manifest.get("layers", []):
            descriptor_blob(td, layer)
        blobs = []
        for path in sorted((pathlib.Path(td) / "blobs" / "sha256").iterdir()):
            digest = sha256_file(path)
            if digest != path.name:
                raise SystemExit(f"blob filename/hash mismatch: {path.name}")
            blobs.append({"digest": f"sha256:{digest}", "size": path.stat().st_size})
        archive_hash = sha256_file(a.archive)
        inventory = {
            "schema": "tailor-os-oci-inventory-v1",
            "image": f"ghcr.io/openclaw/openclaw@{a.index_digest}",
            "targetVersion": TARGET_VERSION,
            "platform": {"os": "linux", "architecture": "amd64"},
            "indexDigest": a.index_digest,
            "manifestDigest": a.manifest_digest,
            "archive": {"name": pathlib.Path(a.archive).name, "sha256": archive_hash, "size": pathlib.Path(a.archive).stat().st_size},
            "source": source,
            "revision": revision,
            "versionLabel": version,
            "blobs": blobs,
        }
        (out / "OCI_INVENTORY.json").write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
        namespace = f"https://github.com/openclaw/openclaw/oci-inventory/{archive_hash}"
        spdx_files = [{
            "SPDXID": f"SPDXRef-Blob-{b['digest'].split(':')[1]}",
            "fileName": f"blobs/sha256/{b['digest'].split(':')[1]}",
            "checksums": [{"algorithm": "SHA256", "checksumValue": b["digest"].split(":")[1]}],
        } for b in blobs]
        spdx = {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "openclaw-2026.9.4-linux-amd64-oci", "documentNamespace": namespace,
            "creationInfo": {"creators": ["Tool: tailor-os-oci-inventory-v1"], "created": "2026-12-08T00:00:00Z"},
            "packages": [{
                "name": "ghcr.io/openclaw/openclaw", "SPDXID": "SPDXRef-Package-OpenClaw",
                "versionInfo": TARGET_VERSION, "downloadLocation": "NOASSERTION", "filesAnalyzed": True,
                "checksums": [{"algorithm": "SHA256", "checksumValue": archive_hash}],
                "supplier": "Organization: OpenClaw", "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
            }],
            "files": spdx_files,
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-OpenClaw"}] +
                [{"spdxElementId": "SPDXRef-Package-OpenClaw", "relationshipType": "CONTAINS", "relatedSpdxElement": f["SPDXID"]} for f in spdx_files],
        }
        (out / "SBOM.spdx.json").write_text(json.dumps(spdx, indent=2, sort_keys=True) + "\n")
        serial = uuid.uuid5(uuid.NAMESPACE_URL, namespace)
        cdx = {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"component": {"type": "container", "name": "ghcr.io/openclaw/openclaw", "version": TARGET_VERSION,
                "bom-ref": a.index_digest, "hashes": [{"alg": "SHA-256", "content": archive_hash}],
                "properties": [{"name": "oci:indexDigest", "value": a.index_digest}, {"name": "oci:manifestDigest", "value": a.manifest_digest}, {"name": "oci:platform", "value": "linux/amd64"}]}},
            "components": [{"type": "file", "name": f"blobs/sha256/{b['digest'].split(':')[1]}", "bom-ref": b["digest"],
                "hashes": [{"alg": "SHA-256", "content": b["digest"].split(":")[1]}],
                "properties": [{"name": "size", "value": str(b["size"])}]} for b in blobs],
        }
        (out / "SBOM.cyclonedx.json").write_text(json.dumps(cdx, indent=2, sort_keys=True) + "\n")
        (out / "SOURCE_IDENTITY.json").write_text(json.dumps({"source": source, "revision": revision, "version": version}, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"status": "PASS", "archiveSha256": archive_hash, "manifestDigest": a.manifest_digest, "platform": "linux/amd64", "revision": revision, "blobCount": len(blobs)}, sort_keys=True))
if __name__ == "__main__":
    main()
