# PixelDrop — Web Security Lab 1

A tiny **avatar + URL-import** service built with **Flask (Python 3.12)**, shipped
in two versions:

| File | Role |
|------|------|
| `vulnerable_upload.py` | intentionally vulnerable app |
| `fixed_upload.py`      | hardened app that closes every exploited weakness |

**Stack choice — why Flask/Python:** the assignment allows any language; Flask is
a minimal, readable web framework, so the two real bugs (unrestricted upload +
SSRF) and their fixes stay front-and-centre instead of being buried in
framework boilerplate. Pillow gives a one-line, industry-standard image
re-encode for the fix.

- **Team:** Silas HAKUZWIMANA — `223001019`, Emelyne UMURERWA — `223004393`
- **Flag format:** `FLAG-223001019-223004393-<random>` (unique per instance)
- **Flag location:** `data/secret.flag` locally (`/data/secret.flag` in Docker) —
  outside the web root, unlinked, reachable only by a working exploit.
- **Ports:** vulnerable app `5001`, fixed app `5002` (both bind `127.0.0.1`).

> ⚠️ The vulnerable app is deliberately insecure. Run it only on localhost.

---

## Scenario & threat model (≤200 words)

**Feature.** PixelDrop lets a signed-in user set a profile **avatar**, either by
uploading an image or by giving a URL to **import** one from.

**Assets.** A per-instance secret (`data/secret.flag`) standing in for
credentials/config the server can read but users must never see.

**Attacker.** An unprivileged but authenticated user — anyone who can reach the
upload and import forms. They can send arbitrary multipart bodies, arbitrary
filenames/Content-Types, and arbitrary `url=` values.

**Goal.** Read a server-side secret / achieve server-side code execution.

**Entry points & capabilities.**
- `POST /upload` — trusts the client filename and Content-Type, never inspects
  bytes, saves into the web root. → plant a polyglot.
- `GET /preview` — renders uploaded bytes as a template. → the polyglot executes
  server-side (SSTI) and reads the flag.
- `GET /import?url=` — fetches any URL with `urllib`, no scheme/IP checks. →
  `file:///data/secret.flag` and internal metadata endpoints are reachable.

Two independent paths reach the flag: **upload→preview SSTI** and **file:// SSRF**.

---

## Quick start

```bash
# 1. create the virtualenv and install Flask + Pillow
make venv          # or: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 2. generate the unique per-instance flag
make seed          # writes data/secret.flag  -> FLAG-223001019-223004393-xxxxxxxx

# 3a. prove the exploit SUCCEEDS against the vulnerable app
make verify-exploit

# 3b. prove the exploit FAILS against the fixed app (9-assertion matrix)
make verify-fix

# or run both:
make verify
```

Each verify script starts the relevant app, runs the checks, writes evidence to
`evidence/`, and stops the app again. No manual server management needed.

### Running the apps by hand

```bash
make run-vuln                     # http://127.0.0.1:5001  (vulnerable)
make run-fixed                    # http://127.0.0.1:5002  (fixed)

# in another terminal, attack the vulnerable app:
make exploit
# or:
.venv/bin/python exploit.py --base http://127.0.0.1:5001 --path both
```

`exploit.py` options: `--path a` (upload+SSTI only), `--path b` (SSRF only),
`--path both` (default); `--flag-path` to set the server-visible flag path
(default is auto-detected locally, `/data/secret.flag` under Docker).

### Docker (optional)

```bash
docker compose run --rm seed      # creates /data/secret.flag in the volume
docker compose up vuln            # vulnerable app on 5001
# then:
.venv/bin/python exploit.py --base http://127.0.0.1:5001 --flag-path /data/secret.flag
docker compose up fixed           # fixed app on 5002
```

---

## The exploit (how the flag is retrieved)

**Path A — polyglot upload + SSTI** (`CWE-434` → `CWE-94`)
1. `POST /upload` a file named `avatar.gif`, Content-Type `image/gif`, whose
   bytes are `GIF89a;` followed by a Jinja2 payload. The magic bytes + header
   satisfy the app's extension/Content-Type "check"; the file is saved verbatim
   into `static/uploads/`.
2. `GET /preview?file=avatar.gif` makes the app read those bytes and render them
   with `render_template_string`, so the payload
   `{{ cycler.__init__.__globals__.os.popen('cat <flag>').read() }}` executes
   server-side and returns the flag.

**Path B — file:// SSRF** (`CWE-918`)
1. `GET /import?url=file:///.../secret.flag` — `urllib` opens the `file://` URL
   and the app echoes the contents straight back.

Both are automated in `exploit.py` and asserted by `verify_exploit.sh`.

---

## Files

```
vulnerable_upload.py   vulnerable Flask app (bugs V1/V2/V3, commented)
fixed_upload.py        hardened Flask app (fixes commented with V1/V2/V3)
templates/             trusted, auto-escaped templates used only by the fixed app
seed.py                creates the unique per-instance flag
exploit.py             attacker script (both paths)
verify_exploit.sh      proves exploit works against the vulnerable app
verify_fix.sh          9-assertion matrix proving the fix holds + safe use works
report/REPORT.md       remediation report (STRIDE, CWE, attack chain, fix table)
SECURITY.md            vulnerability summary / disclosure-style notes
Makefile               convenience targets (see: make help)
Dockerfile, docker-compose.yml   optional containerised run
evidence/              auto-generated proof (transcripts + server logs)
```

## Evidence

`make verify` / the verify scripts populate `evidence/`:
- `exploit_output.txt` — exploit run showing the flag from both paths
- `server_vuln.log`, `server_fixed.log` — server logs
- `verify_fix_result.txt` — 9/9 matrix result

For submission, take a terminal screenshot of `make verify-exploit` (flag
visible) and `make verify-fix` (9/9 PASS).
