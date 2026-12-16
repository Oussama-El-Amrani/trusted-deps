# Hardened Container & Base Image Patterns

## 1. Multi-Stage + Digest-Pinned Distroless Pattern

Keep compilers, package managers, and shells out of the final runtime image:

```dockerfile
# Build stage (pinned by immutable digest)
FROM golang:1.23.4-bookworm@sha256:<64-hex-digest> AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/app

# Final runtime stage (zero shell, non-root, digest-pinned)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:<64-hex-digest>
COPY --from=builder /out/app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
```

## 2. Container Image Verification & SBOM Commands

Run these in CI before pushing or deploying any container image:

```bash
# Scan built image for OS & app CVEs (fail on HIGH/CRITICAL)
trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed <image:tag>

# Generate CycloneDX SBOM from the built image
syft <image:tag> -o cyclonedx-json=image-sbom.cdx.json

# Verify upstream base image signature with Cosign (Sigstore)
cosign verify gcr.io/distroless/static-debian12:nonroot@sha256:<digest> \
  --certificate-oidc-issuer https://accounts.google.com \
  --certificate-identity keyless@distroless.iam.gserviceaccount.com
```
