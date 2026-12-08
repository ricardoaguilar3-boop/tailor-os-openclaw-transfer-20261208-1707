# OpenClaw 2026.9.4 · temporary transfer metadata

**TEMPORARY · TECHNICAL METADATA ONLY**

This repository is designed for one manually dispatched GitHub-hosted Linux x64 job. The job:

- obtains `ghcr.io/openclaw/openclaw@sha256:cc596b846506a5f4cfcee111394a2725f375f01cca2ebb492a161fd1b747f101`;
- selects and verifies `linux/amd64` without running the image;
- exports one OCI archive and generates deterministic blob inventories in JSON, SPDX 2.3 and CycloneDX 1.5 formats;
- bundles the OCI and public evidence into one release asset under 2 GiB, or at most four parts under 2 GiB each and under 8 GiB total;
- creates a **draft** release only and verifies its state, asset sizes and server-reported SHA-256 digests when available.

The job never imports, installs, opens or runs the image. It uses no Actions artifacts, cache, Packages or LFS. The repository must remain public and use only a standard GitHub-hosted runner. Any mismatch or limit breach stops the job. A failed release upload is rolled back.

The draft release and its assets have a maximum retention of 24 hours and must be deleted earlier after confirmed handoff. Repository deletion is intentionally not automated or inferred.
