# SECURITY.md — PixelDrop

> This is a teaching lab. The vulnerable app exists to be exploited. Do **not**
> deploy `vulnerable_upload.py` anywhere network-reachable.

## Vulnerabilities (vulnerable_upload.py)

| ID | Name | CWE | Endpoint |
|----|------|-----|----------|
| V1 | Unrestricted file upload (trusts filename + Content-Type, saves to web root, no size/dim cap) | CWE-434, CWE-646, CWE-434 | `POST /upload` |
| V2 | Server-Side Template Injection via uploaded content | CWE-94, CWE-1336 | `GET /preview` |
| V3 | Server-Side Request Forgery (no scheme/IP checks; `file://` allowed) | CWE-918, CWE-73 | `GET /import` |

V1 + V2 chain into server-side code execution; V3 is an independent file-read /
internal-access primitive. Either reaches `data/secret.flag`.

## Fixes (fixed_upload.py)

- Validate real bytes with Pillow (`verify()`), reject non-images and SVG.
- Re-encode every accepted image to a fresh JPEG (strips EXIF + any trailing
  polyglot payload).
- Server-generated UUID filename; client filename discarded (no traversal).
- Store outside the web root (`data/uploads/`); serve via `/media/<id>` with
  `X-Content-Type-Options: nosniff` and `Content-Disposition`.
- Enforce 2 MiB body cap and 2048 px dimension cap.
- `/preview` renders from trusted, auto-escaped templates — no user content is
  ever compiled as a template (SSTI closed).
- `/import`: scheme allowlist (`http`/`https` only), DNS-resolve the host and
  reject private/loopback/link-local/reserved IPs, do not auto-follow
  redirects (re-validate each hop), cap response size, and require the result
  to be a valid image.

## Reporting

Found an issue in the *fix*? Open an issue describing the request and expected
vs actual behaviour. (No real users or data are involved in this lab.)
