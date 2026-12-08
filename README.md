# OpenClaw 2026.9.4 · temporary transfer metadata

**TEMPORARY · TECHNICAL METADATA ONLY**

This repository is designed for one manually dispatched GitHub-hosted Linux x64 job. The job:

- obtains `ghcr.io/openclaw/openclaw@sha256:cc596b846506a5f4cfcee111394a2725f375f01cca2ebb492a161fd1b747f101`;
- selects and verifies `linux/amd64` without running the image;
- exports one OCI archive and generates deterministic blob inventories in JSON, SPDX 2.3 and CycloneDX 1.5 formats;
- scans generated text evidence with context-aware DLP rules that distinguish machine sizes/IDs from real Spanish phone numbers;
- measures the completed bundle and emits one release asset strictly under 2 GiB, or at most four deterministic parts of at most `2 GiB − 1 byte` each;
- creates an empty **draft** release with the exact commit as target, rediscovers it independently through the releases API, uploads each asset separately, fetches the result by release ID, and requires exact state, sizes and server-reported SHA-256 digests;
- emits a sanitized, phase-specific GitHub Actions error annotation before rollback so the exact failure is recoverable through the check-run annotations API even when signed logs are unavailable.

The job never imports, installs, opens or runs the image. It uses no Actions artifacts, cache, Packages or LFS. The repository must remain public and use only a standard GitHub-hosted runner. Any mismatch, missing digest or limit breach stops the job before a fifth part is created. Cleanup is attempted only after this run has passed the absence preflight and attempted creation, preventing deletion of a pre-existing release.

The draft release and its assets have a maximum retention of 24 hours and must be deleted earlier after confirmed handoff. Repository deletion is intentionally not automated or inferred.
