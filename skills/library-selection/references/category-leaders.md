# Curated Ecosystem Category Leaders (Baseline Reference)

Use this table as a **starting candidate list** for peer benchmarking across
common software categories.

> **Mandatory Verification Rule:** Ecosystems evolve. Never rely on this table
> alone—always run `scripts/benchmark_peers.py` against live registry, GitHub,
> and OSV.dev signals to confirm current adoption, license, maintenance, and
> CVE status before recommending a switch.

---

## Go (Golang)

| Category | Proven Industry Standard(s) / Stdlib-First | Avoid (Legacy / Archived / Niche / Hobby) |
| :--- | :--- | :--- |
| **HTTP Router** | Stdlib `net/http` (Go 1.22+ enhanced routing), `github.com/go-chi/chi/v5`, `github.com/gin-gonic/gin`, `github.com/labstack/echo/v4` | `github.com/gorilla/mux` (maintenance-only), personal/hobby micro-routers |
| **Structured Logging** | Stdlib `log/slog` (Go 1.21+), `go.uber.org/zap`, `github.com/rs/zerolog` | `github.com/sirupsen/logrus` (maintenance mode), unmaintained wrappers |
| **YAML** | `go.yaml.in/yaml/v4` (`github.com/yaml/go-yaml`), `sigs.k8s.io/yaml`, `github.com/goccy/go-yaml` | `gopkg.in/yaml.v2` (legacy), `gopkg.in/yaml.v3` (upstream `go-yaml/yaml` archived), single-author YAML forks |
| **TOML** | `github.com/BurntSushi/toml`, `github.com/pelletier/go-toml/v2` | `github.com/pelletier/go-toml` (v1 legacy) |
| **WebSockets** | `github.com/coder/websocket` (formerly `nhooyr.io/websocket`), `github.com/gorilla/websocket` | Unmaintained personal WebSocket forks |
| **SQLite / Postgres DB** | `github.com/jackc/pgx/v5` (Postgres), `modernc.org/sqlite` (pure Go), `github.com/mattn/go-sqlite3` (CGO) | `github.com/lib/pq` (maintenance mode — prefer `pgx/v5`) |
| **CLI Framework** | Stdlib `flag`, `github.com/spf13/cobra`, `github.com/urfave/cli/v2` | Niche flag parsers with bus factor = 1 |
| **Validation** | `github.com/go-playground/validator/v10`, `github.com/go-ozzo/ozzo-validation/v4` | Ad-hoc personal struct validators |
| **Templating** | Stdlib `html/template`, `text/template`, `github.com/a-h/templ` | Unmaintained template forks |
| **Auth / JWT** | `github.com/golang-jwt/jwt/v5`, `golang.org/x/oauth2`, `github.com/coreos/go-oidc/v3` | `github.com/dgrijalva/jwt-go` (archived + CVEs!) |
| **Errors** | Stdlib `errors` / `fmt.Errorf("%w")` | `github.com/pkg/errors` (archived) |
| **Testing** | Stdlib `testing`, `github.com/stretchr/testify`, `github.com/google/go-cmp` | Obscure assertion wrappers |

---

## JavaScript / TypeScript (npm)

| Category | Proven Industry Standard(s) / Stdlib-First | Avoid (Legacy / Archived / Niche / Hobby) |
| :--- | :--- | :--- |
| **HTTP Client** | Native `fetch` (Node 18+ / browsers), `undici`, `axios`, `ky` | `request` (deprecated), `superagent` (legacy), `node-fetch` on Node 18+ |
| **Date / Time** | Native `Intl.DateTimeFormat` / `Temporal`, `date-fns`, `luxon`, `dayjs` | `moment` (official legacy/maintenance mode) |
| **Validation / Schema** | `zod`, `valibot`, `ajv` (JSON Schema), `typebox` | Unmaintained personal schema validators |
| **WebSockets** | `ws` (Node), native `WebSocket` (Node 22+ / browsers), `socket.io` | Abandoned single-author WS wrappers |
| **YAML / TOML** | `yaml` (eemeli), `js-yaml` (YAML); `smol-toml`, `js-toml` (TOML) | `@iarna/toml` (unmaintained since 2020), unmaintained YAML v1 forks |
| **SQLite / DB** | `better-sqlite3`, native `node:sqlite` (Node 22.5+), `pg`, `drizzle-orm`, `prisma` | Unmaintained C++ SQLite forks |
| **CLI Framework** | Stdlib `util.parseArgs` (Node 18.3+), `commander`, `yargs`, `citty` | Niche CLI parsers |
| **Logging** | `pino`, `winston` | `bunyan` (unmaintained) |
| **State Management (React)** | `@tanstack/react-query` (server), `zustand` / `@reduxjs/toolkit` (client) | Niche solo-maintained state stores |
| **Auth / JWT** | `jose`, `openid-client` | `jsonwebtoken` (slower security cadence; prefer `jose` for modern ESM/WebCrypto) |
| **CSS / UI** | `tailwindcss`, `@radix-ui/*` (`shadcn/ui`), `clsx`, `tailwind-merge` | `node-sass` (deprecated) |
| **Testing** | `vitest`, `jest`, `node:test`, `@playwright/test` | `mocha`+`chai` for new TS projects when `vitest` fits cleanly; `tslint` (deprecated) |

---

## Python (PyPI)

| Category | Proven Industry Standard(s) / Stdlib-First | Avoid (Legacy / Archived / Niche / Hobby) |
| :--- | :--- | :--- |
| **HTTP Client** | `httpx` (sync+async), `requests`, `aiohttp` | `urllib2`, unmaintained wrappers |
| **YAML / TOML** | `PyYAML` (`safe_load` only), `ruamel.yaml`; stdlib `tomllib` (3.11+) / `tomli` | `yaml.load()` unsafe calls, hobby YAML parsers |
| **WebSockets** | `websockets`, `starlette` / `fastapi` native WebSockets | Unmaintained solo WS servers |
| **SQLite / DB** | Stdlib `sqlite3`, `asyncpg` (Apache-2.0), `pg8000` (BSD-3-Clause), `sqlalchemy` (2.x, MIT) | `psycopg` / `psycopg2` (`LGPL-3.0-only` — rejected under strict permissive-only policy), abandoned ORMs |
| **CLI Framework** | Stdlib `argparse`, `click`, `typer` | `docopt` (unmaintained), `optparse` (deprecated) |
| **Logging** | Stdlib `logging`, `structlog` | Personal logging wrappers |
| **Validation / Schema** | `pydantic` (v2), `attrs`, stdlib `dataclasses` | `pydantic` v1 (legacy), `cerberus` (stale) |
| **Templating** | `Jinja2`, `Mako` | Niche personal template engines |
| **Auth / Crypto / JWT** | `cryptography`, `PyJWT`, `authlib` | `pycrypto` (abandoned + CVEs!), `python-jose` (stale maintenance) |
| **Testing** | `pytest`, stdlib `unittest` | `nose` (abandoned & broken on modern Python) |

---

## Rust (crates.io)

| Category | Proven Industry Standard(s) / Stdlib-First | Avoid (Legacy / Archived / Niche / Hobby) |
| :--- | :--- | :--- |
| **HTTP Server / Client** | `axum`, `actix-web`, `hyper`, `reqwest` | `iron` (unmaintained), `nickel` (unmaintained) |
| **Serialization / YAML / TOML** | `serde`, `serde_json`, `toml`, `yaml_serde`, `yaml-rust2` | `serde_yaml` (archived in 2024), `serde_yml` (deprecated & unsound `GHSA-hhw4-xg65-fp2x`) |
| **WebSockets** | `tokio-tungstenite`, `axum::extract::ws` | `websocket` crate (unmaintained) |
| **SQLite / DB** | `sqlx`, `rusqlite`, `diesel`, `tokio-postgres` | Unmaintained personal DB drivers |
| **CLI Framework** | `clap` (v4), `argh` | `structopt` (merged into `clap` v3+/v4) |
| **Logging / Tracing** | `tracing` + `tracing-subscriber`, `log` | Unmaintained logger crates |
| **Auth / Crypto** | `aws-lc-rs`, `rustls`, `ring` *(custom ISC/OpenSSL license files — prefer `aws-lc-rs` for clean SPDX)*, `jsonwebtoken`, `argon2` (RustCrypto) | Custom/hobby crypto crates |
| **Testing** | Built-in `#[test]`, `proptest`, `insta`, `wiremock` | Niche assertion crates |

---

## Java / JVM (Maven Central)

| Category | Proven Industry Standard(s) / Stdlib-First | Avoid (Legacy / Archived / Niche / Hobby) |
| :--- | :--- | :--- |
| **HTTP Client** | Stdlib `java.net.http.HttpClient` (Java 11+), `org.apache.httpcomponents.client5:httpclient5`, `com.squareup.okhttp3:okhttp` | `commons-httpclient:commons-httpclient` (EOL v3), `org.apache.httpcomponents:httpclient` (v4 legacy) |
| **JSON / YAML** | `com.fasterxml.jackson.core:jackson-databind`, `com.fasterxml.jackson.dataformat:jackson-dataformat-yaml`, `org.yaml:snakeyaml` (2.x) | `org.json` (non-OSI "Good, not Evil" license — **AUTO-REJECT!**), `snakeyaml` 1.x (CVEs) |
| **SQLite / DB** | `org.postgresql:postgresql`, `org.xerial:sqlite-jdbc`, `com.zaxxer:HikariCP`, `org.jooq:jooq` *(Apache-2.0 for OSS DBs only; commercial for Oracle/SQL Server)* | `commons-dbcp` v1 (legacy) |
| **Logging** | `org.slf4j:slf4j-api` + `org.apache.logging.log4j:log4j-slf4j2-impl` / `log4j-core` (2.20+, Apache-2.0) | `ch.qos.logback:logback-classic` (`EPL/LGPL` — rejected under strict permissive-only policy), `log4j:log4j` 1.x (EOL + CVEs!) |
| **CLI Framework** | `info.picocli:picocli`, `commons-cli:commons-cli` | Unmaintained arg parsers |
| **Validation** | `jakarta.validation:jakarta.validation-api` + `org.hibernate.validator:hibernate-validator` | `javax.validation` (legacy namespace) |
| **Auth / JWT** | `com.nimbusds:nimbus-jose-jwt`, `io.jsonwebtoken:jjwt-api` | Unmaintained personal JWT libs |
| **Testing** | `org.testng:testng` (Apache-2.0), `org.mockito:mockito-core` (MIT), `org.assertj:assertj-core` (Apache-2.0); `org.junit.jupiter:junit-jupiter` *(EPL-2.0 — requires documented test-scope legal waiver)* | `junit:junit` 4.x (`EPL-1.0`, legacy) |
