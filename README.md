# Sakha Quality Gate

One Node app that replaces n8n. It receives GitHub pull request events, runs the code analysis
tools in Docker, applies the gate rules, reports back to GitHub (a **Quality Gate** check and one
PR comment) and shows every scan in a web UI. Branches can also be analysed on demand from the UI.

```
GitHub ──webhook──> tunnel ──> Sakha Quality Gate (webhook · queue · runner · gate rules · reporter · SQLite · web UI)
   ^                                                                     │
   └──────────────────── check run + PR comment ─────────────────────────┘
```

**No credentials are needed to start the server.** Each user signs in and enters their own GitHub App
(App ID, private key, webhook secret) and SonarQube token on the **Settings** page, so several people
can share one server, each with their own App, repositories and scan history.

## Files

| File | What it is |
|---|---|
| `server.mjs` | Express app: webhook, pages, JSON API |
| `worker.mjs` | Scan queue (in SQLite), runner, GitHub reporter, repository sync |
| `gate.mjs` | Gate rules: pass / fail / incomplete, check and comment texts |
| `settings.mjs` | Per-user settings (GitHub App, SonarQube, tools, rules) |
| `auth.mjs` | User accounts and sessions |
| `db.mjs` | SQLite schema and encryption of stored secrets |
| `views.mjs` | Server-rendered HTML pages |
| `github.mjs` | GitHub App API calls (JWT, installation tokens, checks, comments, branches) |
| `scan.mjs` | Clone + run tools + compare head with base. Also a command-line tool |
| `normalize.mjs` | Merges every tool's output into one format |
| `java-rules.yml` | Example custom Semgrep rules (copy into `~/semgrep-rules/` to use) |
| `Gate_Start.json`, `Gate_Finish.json` | The old n8n workflows. No longer used |

## What you need

- Linux (macOS should work; on Windows use WSL)
- **Docker**, usable without sudo: `docker run --rm hello-world`
- **Node.js 22** or newer, and **git**
- For SonarQube (optional): a SonarQube server, e.g. `docker network create sonar && docker run -d --name sonarqube --network sonar -p 9000:9000 sonarqube:community`

## Start

```bash
npm install
npm start                 # http://localhost:8787
```

Open the address. The first visit asks you to **create the admin account**. The admin adds other
users on the **Users** page; every user signs in and sets up their own GitHub App in **Settings**.

To receive GitHub events, give the app a public address:

```bash
cloudflared tunnel --url http://localhost:8787      # or: ngrok http 8787
PUBLIC_URL=https://<the tunnel address> npm start  # optional: makes "Details" links in GitHub point to the report
```

## Scan a public repository by link (no GitHub App)

On the **Projects** page, paste the link of a public repository (`https://github.com/owner/repo`,
`…repo.git`, a branch link `…/tree/<branch>`, or a GitLab link) and click **Add and scan**. No GitHub App
or token is needed: the app checks the repository is public with `git ls-remote`, adds it as a project and
scans it. Later scans use **Analyse branch** on the project page, the same as for App repositories: a
branch is compared with the default branch, and the default branch gets a full scan. Results stay in the
app. Automatic pull request checks need the GitHub App. Remove a link-added project with **Remove** on its page.

**Private repositories** (for example someone else's): open *Private repository? Add an access token* under
the link and paste a token from someone who can read it. GitHub: a fine-grained personal access token with
**Contents: Read-only** on that repository (or a classic token with the `repo` scope). GitLab: a token with
**read_repository**. The token is checked against the repository first, stored encrypted for that project
only, used only by git (passed in memory, never written to disk or given to the tool containers) and never
shown again. If the repository is actually public, the token is not saved. Replace or remove it later in
the project's **Access token** section, e.g. when it expires.

Allowed hosts come from `ALLOWED_HOSTS` (default `github.com,gitlab.com`). JSON:
`POST /api/projects {"url": "...", "branch": "optional", "token": "optional", "scan": true}`.

## Connect GitHub (each user)

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App** (or edit your existing one):

| Field | Value |
|---|---|
| Webhook URL | `https://<tunnel address>/github/webhook` (the Settings page shows the exact URL) |
| Webhook secret | a random text: `openssl rand -hex 24` |
| Repository permissions | **Checks**: Read and write · **Pull requests**: Read and write · **Contents**: Read-only · Metadata: Read-only |
| Subscribe to events | **Pull request** (installation events are always sent to an App) |

Then, in the Quality Gate UI → **Settings → GitHub App**: enter the **App ID**, paste (or choose) the
**private key** `.pem` file, and the **webhook secret**. **Save and test** checks them with GitHub and
reads the repositories where the App is installed. Use **Connect GitHub** on the Projects page to
install the App on more repositories; they appear by themselves (installation events), or click
**Sync repositories**.

All users share one webhook URL. The app tells deliveries apart by the App id GitHub sends with each
delivery and checks the signature with that user's secret. One GitHub App can be connected by one
user only.

To block merging on a failed gate: repository Settings → Branches → branch protection rule →
*Require status checks to pass* → **Quality Gate**.

## SonarQube (each user, optional)

Settings → SonarQube: the URL the app reaches SonarQube at (`http://localhost:9000`), the URL the
scanner containers use (`http://sonarqube:9000`), the Docker network SonarQube is on (`sonar`) and a
SonarQube **user token**. **Test connection** checks the server and the token. Without a token the
SonarQube tool is skipped.

## How scans work

**Pull request (automatic):** opened / synchronize / reopened / ready for review → signature checked
→ scan saved as queued → Quality Gate check created → the runner scans the PR head and its base and
marks what the PR adds → gate rules → check completed and the PR comment created or updated → the
report is in the UI. A newer push to the same PR cancels an older scan that has not started.

**Branch (on demand):** Project page → pick a branch → **Analyse**. A branch other than the default
is compared with the default branch, so you see what it adds and get a verdict. The default branch
gets a full scan: every finding is listed and the verdict is for information only. Nothing is posted
to GitHub.

Scans run one at a time, in order. The queue is in the database, so a restart does not lose it.

### Gate rules (Settings → Tools and gate rules)

Only findings the change **added** count (all findings when there is nothing to compare with).

| Rule | Fails when |
|---|---|
| Vulnerabilities | Any new security problem at or above the chosen severity (default: high) |
| Secrets | Any new secret (Gitleaks, Semgrep, Trivy, SonarQube) |
| Dependencies | Any new vulnerable package at or above the chosen severity |

If a tool could not run, the verdict is **incomplete** (grey), not pass.

## Rules (each user)

The **Rules** page decides which rules count, and lets you add your own. Changes apply to the next scan.

**Rule library (no-code).** Every rule is listed with an on/off switch; switch one off to ignore it.
Sources: *Seen in your scans* (every rule that reported something, from any tool), *Semgrep* (all rules of
the `p/default` and `p/secrets` packs, from the Semgrep registry), *Gitleaks* (its built-in rules),
*SonarQube* (the rules of your SonarQube server) and *Your custom rules*. Search and filter by severity,
type, language and status; **Ignore all matching** / **Switch all matching on** work on the filtered list.
Ignored rules are removed from scan results before the gate decides, and the report says how many
findings they hid. A finding is hidden only when every rule that reported it is off. A vulnerable package
can be ignored by its CVE or GHSA id.

**Custom rules.** Two engines:

| Engine | For | Format |
|---|---|---|
| Semgrep | Code in 30+ languages, plus generic and plain-text / regex rules for any file | YAML `rules:` list |
| Gitleaks | Secrets (keys, tokens, passwords) | TOML `[[rules]]` blocks, added to the default Gitleaks rules |

Add them three ways: the **no-code builder** (rule id, message, severity, type, languages, what to look for,
exceptions, paths, how to fix), **Write rule** (editor with an example), or **Upload file** (.yml / .toml).
**Try it on a snippet** runs the rule against code you paste and shows the matches. Every save is
test-run in the tool first, so a broken rule can never make a scan fail. Rule sets can be switched off,
edited and downloaded.

To add SonarQube rules, use SonarQube's own Quality Profiles; this page can ignore them.
Rule files in `SEMGREP_RULES_DIR` (default `~/semgrep-rules`) still apply to every user of the server.

## Pages and API

Pages: **Projects** · **Project** (scan history, Analyse branch) · **Scan** (progress while it runs,
then the report: verdict, rules, summary, tools, findings with filters and how-to-fix, CSV) ·
**Settings** · **Users** (admin).

The JSON API uses the same sign-in (session cookie):

| Method | Path | Purpose |
|---|---|---|
| POST | `/github/webhook` | GitHub events (signature checked) |
| GET | `/api/projects` | Your projects |
| GET | `/api/projects/:id/branches` | Branches from GitHub |
| POST | `/api/projects/:id/scans` | `{ "branch": "..." }` starts a branch scan |
| GET | `/api/scans/:id` | Status and summary (`?log=1` adds the log) |
| GET | `/api/scans/:id/findings` | Filters: `severity`, `category`, `tool`, `new=1` |
| GET | `/api/scans/:id/report.csv` | CSV download (same filters) |
| GET | `/health` | Liveness, queue length (no sign-in) |

## Server settings (environment variables, all optional)

| Variable | Default | Meaning |
|---|---|---|
| `PORT`, `HOST` | `8787`, `127.0.0.1` | Where the app listens |
| `PUBLIC_URL` | none | Public address, used for links from GitHub to reports |
| `DATA_DIR` | `./data` | SQLite database, `master.key`, clones (`work/`) |
| `APP_SECRET_KEY` | `DATA_DIR/master.key` | 64 hex characters used to encrypt stored secrets |
| `TRUST_PROXY` | `loopback` | Express trust proxy (for the tunnel's `X-Forwarded-Proto`) |
| `TOOL_TIMEOUT_SEC` | `600` | Time limit per tool |
| `TOOL_MEMORY`, `TOOL_CPUS` | `2g`, `2` | Limits per tool container |
| `DOCKER_DNS` | none | DNS for the tool containers, e.g. `8.8.8.8,1.1.1.1` |
| `SEMGREP_RULES_DIR` | `~/semgrep-rules` | Your own Semgrep rules (`*.yml`) |
| `IMAGE_*` | `:latest` tags | Pin tool images to fixed versions for repeatable results |
| `RUNNER_WORK_DIR`, `RUNNER_CACHE_DIR` | `DATA_DIR/work`, `~/.cache/gate-runner` | Clones (deleted after each scan) and caches |

GitHub App and SonarQube credentials are **not** environment variables any more; they are entered in the UI.

## Security notes

- Secrets typed into Settings are encrypted (AES-256-GCM) in the database and never sent back to the
  browser. **Back up `data/master.key` with `data/quality-gate.db`**; without the key, users must
  enter their secrets again.
- Passwords are hashed with scrypt. Sessions are HttpOnly, SameSite=Lax cookies.
- Each user sees only their own projects and scans.
- Each tool runs in its own container with memory, CPU, process and time limits, no extra
  privileges and your user id. Scanners get the code read-only; npm never runs package scripts.
- The GitHub token is passed to git in memory only and never given to a container. The SonarQube
  token is passed to the scanner container through the environment, not on the command line.
- ESLint and the Maven build (SonarQube) run the scanned repository's own config and build, inside a
  container without credentials. Only connect repositories you trust.

## Command line scan (unchanged)

```bash
node scan.mjs https://github.com/owner/repo.git <head> [base]       # writes findings.json
GIT_TOKEN=<token> SONAR_TOKEN=<token> node scan.mjs ...             # private repo, with SonarQube
```

## If something does not work

| What you see | Look at |
|---|---|
| No check appears on the PR | GitHub App → Advanced → Recent Deliveries. 401 = the webhook secret in Settings differs from the App's. A failed delivery = wrong tunnel address or the app is not running |
| Check stays "queued" | Another scan is running (Projects page shows the queue), or open the scan in the UI and read its log |
| A tool fails with "mounts denied" | Docker Desktop: keep `DATA_DIR` / `RUNNER_WORK_DIR` under your home folder |
| SonarQube is skipped | No token in Settings, or **Test connection** fails |
# SakhaQualityGate
