#!/usr/bin/env python3
"""
fixed_upload.py -- PixelDrop (SECURE version).

Same features as vulnerable_upload.py, but every exploited weakness is fixed.
Each fix is commented with the vulnerability id it closes (V1/V2/V3).

  GET  /                -> upload form + URL import form
  POST /upload          -> validate + re-encode + store OUTSIDE web root
  GET  /preview         -> safe, auto-escaped caption (no template injection)
  GET  /import?url=...   -> SSRF-hardened fetch (http/https only, no private IPs)
  GET  /media/<uuid>    -> serve stored images with hardening headers

Run:  python3 fixed_upload.py   (defaults to port 5002)
"""
import io
import ipaddress
import os
import socket
import uuid
from urllib.parse import urlsplit

from flask import (
    Flask,
    Response,
    abort,
    render_template,
    request,
    send_file,
)
from markupsafe import escape
from PIL import Image

import urllib.request
import urllib.error
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
# FIX V1: store uploads OUTSIDE the web root (./data, not ./static).
STORE_DIR = os.path.join(HERE, "data", "uploads")
os.makedirs(STORE_DIR, exist_ok=True)

# FIX V1: hard caps on request body and image dimensions.
MAX_UPLOAD_BYTES = 2 * 1024 * 1024        # 2 MiB
MAX_DIMENSION = 2048                       # px per side
MAX_IMPORT_BYTES = 2 * 1024 * 1024        # 2 MiB for URL import
ALLOWED_IMPORT_SCHEMES = {"http", "https"}  # FIX V3: scheme allowlist (no file://)

app = Flask(__name__, static_folder=None)
# FIX V1: Flask rejects bodies larger than this before we ever touch them.
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

# A tiny in-memory map of uuid -> on-disk filename (demo-grade "DB").
STORE = {}


def _reload_store():
    for fn in os.listdir(STORE_DIR):
        if fn.endswith(".jpg"):
            STORE[fn[:-4]] = fn


_reload_store()


@app.after_request
def security_headers(resp: Response) -> Response:
    # FIX: defence-in-depth response headers.
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if resp.mimetype == "text/html":
        # Our pages ship one inline stylesheet and load avatars from same-origin
        # /media only. Everything else is denied.
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
            "base-uri 'none'; form-action 'self'",
        )
    else:
        # Served user content (images) is locked all the way down.
        resp.headers.setdefault("Content-Security-Policy", "default-src 'none'")
    return resp


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
def handle_error(e):
    # Styled, consistent error page (a refused request is often a blocked attack).
    code = getattr(e, "code", 500)
    message = getattr(e, "description", str(e))
    return render_template("error.html", code=code, message=message), code


@app.route("/")
def index():
    # FIX V2: rendered from a trusted template with autoescaping on; no user
    # content is ever concatenated into a template string.
    return render_template("index.html", items=sorted(STORE.keys()))


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("avatar")
    if not f:
        abort(400, "no file")

    raw = f.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        abort(413, "file too large")

    # FIX V1: validate the REAL bytes, not the extension or Content-Type.
    # Pillow.verify() parses the container; non-images raise and are rejected.
    try:
        probe = Image.open(io.BytesIO(raw))
        probe.verify()
    except Exception:  # noqa: BLE001
        abort(400, "not a valid image")

    # FIX V1: SVG is a vector/XML format (XSS/XXE risk) -> disallowed.
    # Only raster formats we can safely re-encode are accepted.
    img = Image.open(io.BytesIO(raw))
    if img.format not in {"JPEG", "PNG", "GIF", "WEBP", "BMP"}:
        abort(400, f"unsupported format {img.format}")

    # FIX V1: enforce dimension caps.
    if img.width > MAX_DIMENSION or img.height > MAX_DIMENSION:
        abort(413, "image dimensions too large")

    # FIX V1/V2: re-encode to a brand-new JPEG. This strips EXIF, any trailing
    # polyglot payload, and any embedded script/markup -- only pixels survive.
    img = img.convert("RGB")
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=85)
    out.seek(0)

    # FIX V1: server-generated UUID filename; the client name is discarded,
    # so path traversal and extension tricks are impossible.
    file_id = uuid.uuid4().hex
    dest = os.path.join(STORE_DIR, file_id + ".jpg")
    with open(dest, "wb") as fh:
        fh.write(out.read())
    STORE[file_id] = file_id + ".jpg"

    return render_template("uploaded.html", file_id=file_id)


@app.route("/preview")
def preview():
    file_id = request.args.get("file", "")
    # FIX V2: only accept known ids; never read an arbitrary path.
    if file_id not in STORE:
        abort(404)
    # FIX V2: caption is escaped data passed as a template VARIABLE, not code.
    caption = escape(f"avatar {file_id}")
    return render_template("preview.html", file_id=file_id, caption=caption)


@app.route("/media/<file_id>")
def media(file_id: str):
    # FIX V1: validate id shape and look it up; no user path reaches the FS.
    if file_id not in STORE or not file_id.isalnum():
        abort(404)
    path = os.path.join(STORE_DIR, STORE[file_id])
    # FIX: force a safe content type, disable sniffing, force download-style
    # handling so a stored file can never be interpreted as active content.
    resp = send_file(path, mimetype="image/jpeg", conditional=True)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Disposition"] = f'inline; filename="{file_id}.jpg"'
    return resp


def _assert_public_host(host: str):
    """FIX V3: resolve the host and reject any non-public address."""
    infos = socket.getaddrinfo(host, None)
    if not infos:
        abort(400, "cannot resolve host")
    for info in infos:
        addr = info[4][0]
        ip = ipaddress.ip_address(addr)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            abort(400, f"blocked non-public address {addr}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # FIX V3: do not auto-follow redirects; we re-validate each hop ourselves.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_fetch(url: str, max_hops: int = 3) -> bytes:
    opener = urllib.request.build_opener(_NoRedirect)
    hops = 0
    while True:
        parts = urlsplit(url)
        # FIX V3: scheme allowlist -- file://, ftp://, gopher:// all rejected.
        if parts.scheme not in ALLOWED_IMPORT_SCHEMES:
            abort(400, f"scheme not allowed: {parts.scheme!r}")
        if not parts.hostname:
            abort(400, "missing host")
        # FIX V3: DNS resolve + reject private/loopback/link-local/reserved.
        _assert_public_host(parts.hostname)
        try:
            resp = opener.open(url, timeout=5)
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location")
                if not loc or hops >= max_hops:
                    abort(400, "too many redirects")
                hops += 1
                # FIX V3: re-validate the redirect target on the next loop.
                url = urllib.parse.urljoin(url, loc)
                continue
            abort(502, f"http error {e.code}")
        # FIX V3: cap the number of bytes we read from the remote.
        data = resp.read(MAX_IMPORT_BYTES + 1)
        if len(data) > MAX_IMPORT_BYTES:
            abort(413, "remote file too large")
        return data


@app.route("/import")
def import_url():
    url = request.args.get("url", "")
    if not url:
        abort(400, "missing url")
    data = _safe_fetch(url)
    # FIX V1/V3: validate the fetched bytes are a real raster image before
    # doing anything with them; never echo arbitrary fetched content back.
    try:
        img = Image.open(io.BytesIO(data))
        img.verify()
    except Exception:  # noqa: BLE001
        abort(400, "imported URL is not a valid image")
    return "imported a valid image ({} bytes)".format(len(data))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5002"))
    # Bind localhost by default (safe for bare-metal). In Docker set HOST=0.0.0.0
    # so the published port can reach the app inside the container.
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"[+] PixelDrop FIXED app on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
