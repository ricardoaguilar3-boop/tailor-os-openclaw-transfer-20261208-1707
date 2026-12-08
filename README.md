# OpenClaw 2026.9.4 · temporary transfer metadata

**TEMPORARY · TECHNICAL METADATA ONLY**

This repository is designed for one manually dispatched GitHub-hosted Linux x64 job. The job:

- obtains `ghcr.io/openclaw/openclaw@sha256:cc596b846506a5f4cfcee111394a2725f375f01cca2ebb492a161fd1b747f101`;
- selects and verifies `linux/amd64` without running the image;
- exports one OCI archive and generates deterministic blob inventories in JSON, SPDX 2.3 and CycloneDX 1.5 formats;
- scans generated text evidence with context-aware DLP rules that distinguish machine sizes/IDs from real Spanish phone numbers;
- measures the completed bundle and emits one release asset strictly under 2 GiB, or at most four deterministic parts of at most `2 GiB − 1 byte` each;
- creates an empty **draft** by REST API with the exact commit as target, takes `id` and `upload_url` directly from the HTTP 201 response, validates by `GET /releases/{id}`, uploads each asset through that returned URL, fetches the same ID again and requires exact state, sizes and server-reported SHA-256 digests;
- never rediscovers the draft by listing releases, so collection-read delay cannot invalidate a successful create;
- emits a sanitized, phase-specific GitHub Actions error annotation with HTTP status before rollback, preserving evidence through the check-run annotations API even when signed logs are unavailable.

The job never imports, installs, opens or runs the image. It uses no Actions artifacts, cache, Packages or LFS. The repository must remain public and use only a standard GitHub-hosted runner. Any mismatch, missing digest or limit breach stops the job before a fifth part is created. Cleanup by release ID is attempted only after HTTP 201 confirms an owned draft; if that response is malformed and omits the ID, the unique run tag is the bounded fallback. A non-201 create never triggers deletion of an unowned resource.

The draft release and its assets have a maximum retention of 24 hours and must be deleted earlier after confirmed handoff. Repository deletion is intentionally not automated or inferred.
