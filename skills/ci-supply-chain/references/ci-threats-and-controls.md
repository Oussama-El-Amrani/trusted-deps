# CI/CD Supply-Chain Threats & Controls

## 1. Mutable Action Tags (`tj-actions/changed-files` CVE-2025-30066 Class)

Git tags (`@v4`, `@v4.2`) are mutable pointers. If an upstream action repo is
compromised, attackers force-push the tag to malicious code that dumps CI
memory and secrets across thousands of pipelines simultaneously.

**Hardened Pattern:**
```yaml
permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
```

## 2. `pull_request_target` Arbitrary Code Execution

`pull_request_target` runs in the context of the **base** repository with write
tokens and secrets. Checking out and executing fork PR code (`ref: ${{
github.event.pull_request.head.sha }}`) hands repository secrets directly to
untrusted external contributors.

**Rule:** Use `on: pull_request` for building/testing untrusted code. Never
checkout PR head code inside a `pull_request_target` workflow.

## 3. Script-Injection via `${{ github.event.* }}`

Never interpolate untrusted fields (`github.event.issue.title`,
`github.event.pull_request.head.ref`, commit messages) directly inside `run:`
shell scripts. Pass them through an `env:` variable instead.

## 4. `curl | bash` in CI & Makefiles

Piping remote URLs into a shell executes unverified code that can change
silently between runs.

**Hardened Pattern:**
```bash
curl -fsSL -o tool.tar.gz "https://example.com/tool-v1.2.3-linux-amd64.tar.gz"
echo "<expected-sha256>  tool.tar.gz" | sha256sum -c -
tar -xzf tool.tar.gz
```

## 5. Release Cooldown (`minimumReleaseAge`)

Enforce a 7-day cooldown on routine dependency bumps via Renovate
(`minimumReleaseAge: "7 days"`) or Dependabot cooldown settings so newly
published compromised releases are caught by the ecosystem before landing in
your repository.
