---
name: container-supply-chain
description: >-
  Container base image and Dockerfile supply-chain security skill for
  mission-critical software. Use BEFORE creating, editing, or auditing
  Dockerfile, Containerfile, or docker-compose.yml files. Enforces @sha256:
  digest pinning, blocks :latest and EOL base images, prevents curl|bash and
  ADD remote URLs, enforces non-root USER, and recommends minimal/distroless
  verified images.
---

# Container Base Image & Dockerfile Supply-Chain Security

Locking every application package means little if the container ships an
unpinned `:latest` image, an EOL OS distro with hundreds of unpatched CVEs, or
executes `curl | bash` as `root` during build. Apply this skill whenever
authoring or auditing container definitions.

## Step 1: Run the Automated Container Auditor

Run the bundled zero-dependency scanner against the repository:

```bash
python3 <container-supply-chain-dir>/scripts/audit_containers.py --path . [--json]
```

Exit codes follow the unified fail-closed contract:
- `0` = No `P0`/`P1` findings
- `1` = `P0` or `P1` container supply-chain findings detected
- `3` = Invalid path / scan error

---

## Step 2: Enforce Non-Negotiable Container Hard Gates

| Gate | Requirement | Severity if Violated |
| :--- | :--- | :---: |
| **Immutable Digest Pinning (`@sha256:`)** | Every external `FROM` and compose `image:` (except `scratch`) MUST be pinned to an immutable `@sha256:<64-hex>` digest (e.g., `gcr.io/distroless/static-debian12:nonroot@sha256:...`). Never use `:latest` or floating tags alone. | `P1` |
| **Supported, Trusted Base Images** | Use minimal, verified base images (Google Distroless, Chainguard, Docker Official Images, Red Hat UBI). Reject EOL distros/runtimes (`ubuntu:18.04`/`20.04`, `debian:buster`, `node:16`/`18`, `python:3.8`/`3.9`, `alpine:3.16`). | `P1` |
| **No `curl \| bash` or `ADD https://`** | Never pipe remote URLs into a shell in `RUN` and never use `ADD http(s)://...` (no checksum verification). Download verified artifacts in a builder stage with `sha256sum -c`. | `P0` |
| **Non-Root Runtime `USER`** | Final runtime stage MUST set a non-root `USER` (numeric UID or `nonroot`), never default `root` / `USER 0`. | `P1` |
| **No `privileged: true`** | Never grant `privileged: true` in `docker-compose.yml` or container specs. | `P0` |

See [references/dockerfile-hardening.md](./references/dockerfile-hardening.md)
for hardened multi-stage templates, Trivy/Grype scanning, and Cosign signature
verification.
