#!/usr/bin/env python3
"""
vulnerable_upload.py -- PixelDrop (INTENTIONALLY VULNERABLE).

A tiny avatar + URL-import service. DO NOT deploy this anywhere reachable.

Feature set:
  GET  /                -> upload form + URL import form
  POST /upload          -> save an "avatar" to static/uploads/ (VULNERABLE)
  GET  /preview         -> render an avatar "caption" (VULNERABLE: SSTI)
  GET  /import?url=...   -> fetch a remote image by URL (VULNERABLE: SSRF)
  GET  /uploads/<name>  -> served automatically by Flask from static/

=============================================================================
INTENTIONAL VULNERABILITIES (at least two real mistakes, as required):

  V1. Unrestricted file upload (CWE-434)
      - Trusts the client-supplied filename (no sanitisation, no UUID).
      - Trusts the Content-Type header / extension only; never checks the
        real bytes. A GIF89a-prefixed polyglot sails through.
      - Saves into static/uploads/ which Flask serves directly (web root).
      - No size or dimension limit.

  V2. Server-Side Template Injection (CWE-94 / CWE-1336)
      - /preview builds a caption from attacker-controlled file content and
        passes it to render_template_string(), so {{ ... }} is executed.
      - This is the "polyglot image executes server-side" path: upload a GIF
        whose bytes contain a Jinja2 payload, then preview it to run code and
        read /data/secret.flag.  (Analogous to a PHP webshell, but in Python.)

  V3. Server-Side Request Forgery (CWE-918)
      - /import fetches ANY url with urllib (which supports file://, http,
        https, ftp, ...). No scheme allowlist, no IP checks. So
        file:///data/secret.flag is read straight off disk, and internal
        http://169.254.169.254/... metadata endpoints are reachable.

Two independent paths reach the flag: V1+V2 (upload->preview SSTI) and V3
(file:// SSRF).
=============================================================================
"""
import os
import urllib.request

from flask import (
    Flask,
    render_template_string,
    request,
)

HERE = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(HERE, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__, static_folder="static")

# ---------------------------------------------------------------------------
# Presentation only. The styling below changes nothing about the behaviour:
# the vulnerabilities V1/V2/V3 live in the view functions, not the markup.
# Accent colour is red to signal "this is the INTENTIONALLY VULNERABLE build".
# ---------------------------------------------------------------------------
CSS = """
:root{
  --accent:#ef4444; --accent-2:#f97316; --bg:#0b1220; --panel:#111c33;
  --panel-2:#16233f; --border:#243557; --text:#e6edf7; --muted:#94a3b8;
  --ok:#10b981; --danger:#ef4444;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  background:radial-gradient(1200px 600px at 15% -10%,#1a2440,transparent),var(--bg);color:var(--text);line-height:1.55}
a{color:#93c5fd;text-decoration:none}
a:hover{text-decoration:underline}
.nav{display:flex;align-items:center;justify-content:space-between;padding:14px 24px;
  border-bottom:1px solid var(--border);background:rgba(10,16,30,.72);backdrop-filter:blur(8px);
  position:sticky;top:0;z-index:10}
.brand{display:flex;align-items:center;gap:11px;font-weight:700;font-size:18px;letter-spacing:.3px}
.logo{width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,var(--accent),var(--accent-2));
  display:grid;place-items:center;color:#fff;font-weight:800;font-size:16px;box-shadow:0 4px 14px rgba(239,68,68,.4)}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.9px;padding:6px 12px;border-radius:999px;border:1px solid}
.badge.danger{color:#fecaca;background:rgba(239,68,68,.14);border-color:rgba(239,68,68,.45)}
.badge.safe{color:#bbf7d0;background:rgba(16,185,129,.14);border-color:rgba(16,185,129,.45)}
.wrap{max-width:940px;margin:0 auto;padding:34px 24px 72px}
.hero h1{font-size:30px;margin:6px 0 10px}
.hero .sub{color:var(--muted);max-width:660px;font-size:15px}
.card{background:linear-gradient(180deg,var(--panel),var(--panel-2));border:1px solid var(--border);
  border-radius:16px;padding:22px 24px;margin:18px 0;box-shadow:0 12px 34px rgba(0,0,0,.28)}
.card h2{margin:0 0 4px;font-size:17px;display:flex;align-items:center;gap:8px}
.card .hint{color:var(--muted);font-size:13px;margin:0 0 16px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:720px){.grid{grid-template-columns:1fr}}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:7px;font-weight:500}
input[type=text]{width:100%;padding:11px 13px;border-radius:10px;border:1px solid var(--border);
  background:#0b1526;color:var(--text);font-size:14px;outline:none}
input[type=text]:focus{border-color:var(--accent)}
input[type=file]{width:100%;font-size:13px;color:var(--muted)}
input[type=file]::file-selector-button{margin-right:12px;padding:9px 14px;border-radius:10px;
  border:1px solid var(--border);background:#0b1526;color:var(--text);cursor:pointer}
.btn{display:inline-flex;align-items:center;gap:8px;margin-top:15px;padding:11px 20px;border:none;border-radius:10px;
  background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;font-weight:600;cursor:pointer;font-size:14px}
.btn:hover{filter:brightness(1.09)}
.btn.ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.muted{color:var(--muted)}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:14px;margin-top:4px}
.tile{background:#0b1526;border:1px solid var(--border);border-radius:12px;padding:10px;text-align:center;font-size:12px;overflow:hidden}
.tile img{width:100%;height:92px;object-fit:cover;border-radius:8px;background:#1e293b;margin-bottom:8px}
.tile .fn{display:block;color:var(--muted);word-break:break-all;margin-bottom:6px}
.empty{color:var(--muted);font-size:14px;padding:8px 0}
.vlist{margin:0;padding:0;list-style:none}
.vrow{border-left:3px solid var(--danger);padding:3px 0 3px 15px;margin:14px 0}
.vrow.ok{border-left-color:var(--ok)}
.vrow b{display:block;margin-bottom:2px}
.vrow span{color:var(--muted);font-size:13px}
.chip{display:inline-block;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  background:#0b1526;border:1px solid var(--border);border-radius:6px;padding:2px 8px;color:#c7d2fe;margin-left:6px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1526;padding:2px 6px;border-radius:5px;
  border:1px solid var(--border);font-size:12.5px;color:#fcd9d6}
.flow{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:#cbd5e1;
  background:#0b1526;border:1px solid var(--border);border-radius:10px;padding:14px 16px;overflow-x:auto;white-space:pre}
footer{border-top:1px solid var(--border);color:var(--muted);font-size:13px;padding:22px 24px;text-align:center}
footer code{color:#fca5a5}
"""

NAV = (
    '<div class="nav"><div class="brand"><div class="logo">P</div>'
    'PixelDrop</div>'
    '<span class="badge danger">● Vulnerable build</span></div>'
)

FOOTER = (
    "<footer>PixelDrop &mdash; Web Security Lab 1 &nbsp;·&nbsp; "
    "intentionally vulnerable &nbsp;·&nbsp; run on localhost only &nbsp;·&nbsp; "
    "students <code>223001019</code> (Silas HAKUZWIMANA) &amp; "
    "<code>223004393</code> (Emelyne UMURERWA)</footer>"
)


def page(body, title="PixelDrop (vulnerable)"):
    """Wrap a body fragment in the full styled HTML shell (no Jinja)."""
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        "<title>" + title + "</title><style>" + CSS + "</style></head><body>"
        + NAV + '<div class="wrap">' + body + "</div>" + FOOTER
        + "</body></html>"
    )


INDEX_HTML = (
    "<!doctype html><html lang=en><head><meta charset=utf-8>"
    '<meta name=viewport content="width=device-width,initial-scale=1">'
    "<title>PixelDrop (vulnerable)</title><style>" + CSS + "</style></head><body>"
    + NAV +
    """
<div class="wrap">
  <div class="hero">
    <h1>Your avatar, dropped in a pixel.</h1>
    <p class="sub">PixelDrop is a tiny avatar service: upload an image, or import
      one from a URL. This is the <b>intentionally vulnerable</b> build used in
      Web Security Lab 1 &mdash; it is here to be attacked, not deployed.</p>
  </div>

  <div class="card">
    <h2>📘 About this lab</h2>
    <p class="hint">A unique flag (<code>FLAG-223001019-223004393-…</code>) lives in a
      secret file outside the web root. It is not linked anywhere. Your job is to
      reach it by abusing the two features below &mdash; then fix the code so the
      same attacks fail.</p>
    <ul class="vlist">
      <li class="vrow"><b>V1 · Unrestricted upload <span class="chip">CWE-434</span></b>
        <span>/upload trusts the filename &amp; Content-Type, never checks the real
        bytes, and saves into the web root with no size limit.</span></li>
      <li class="vrow"><b>V2 · Template injection <span class="chip">CWE-94</span></b>
        <span>/preview renders uploaded bytes as a template, so a polyglot image
        carrying a <code>&#123;&#123; ... &#125;&#125;</code> payload runs server-side.</span></li>
      <li class="vrow"><b>V3 · Server-side request forgery <span class="chip">CWE-918</span></b>
        <span>/import fetches any URL with no scheme or IP checks, so
        <code>file:///…</code> reads local files straight off disk.</span></li>
    </ul>
    <div class="flow">attacker ─▶ POST /upload (GIF89a;&#123;&#123;payload&#125;&#125;) ─▶ GET /preview ─▶ code runs ─▶ FLAG
attacker ─▶ GET /import?url=file:///data/secret.flag ─▶ file read ─▶ FLAG</div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>⬆️ Upload an avatar</h2>
      <p class="hint">Pick an image file. (The server won't look too closely.)</p>
      <form action="/upload" method="post" enctype="multipart/form-data">
        <label>Image file</label>
        <input type="file" name="avatar">
        <button class="btn" type="submit">Upload avatar</button>
      </form>
    </div>
    <div class="card">
      <h2>🔗 Import from URL</h2>
      <p class="hint">Fetch a remote image by its address.</p>
      <form action="/import" method="get">
        <label>Image URL</label>
        <input type="text" name="url" placeholder="https://example.com/pic.png">
        <button class="btn" type="submit">Import avatar</button>
      </form>
    </div>
  </div>

  <div class="card">
    <h2>🖼️ Avatar gallery</h2>
    <p class="hint">Everything uploaded so far.</p>
    {% if files %}
    <div class="gallery">
      {% for f in files %}
      <div class="tile">
        <img src="/uploads/{{ f }}" alt="" onerror="this.style.display='none'">
        <span class="fn">{{ f }}</span>
        <a href="/preview?file={{ f }}">preview →</a>
      </div>
      {% endfor %}
    </div>
    {% else %}
    <p class="empty">No avatars yet. Upload one above.</p>
    {% endif %}
  </div>
</div>
"""
    + FOOTER + "</body></html>"
)


@app.route("/")
def index():
    try:
        files = sorted(os.listdir(UPLOAD_DIR))
    except FileNotFoundError:
        files = []
    return render_template_string(INDEX_HTML, files=files)


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("avatar")
    if not f:
        return page('<div class="card"><h2>No file</h2>'
                    '<p class="hint">Choose an image to upload.</p>'
                    '<a class="btn ghost" href="/">Back</a></div>'), 400

    # VULN V1: original, attacker-controlled filename is trusted verbatim.
    filename = f.filename or "upload.bin"

    # VULN V1: "validation" trusts only the client Content-Type header.
    # The actual bytes are never inspected, so a polyglot is accepted.
    ctype = f.content_type or ""
    allowed = ctype.startswith("image/") or filename.lower().endswith(
        (".gif", ".png", ".jpg", ".jpeg", ".svg", ".html")
    )
    if not allowed:
        return page('<div class="card"><h2>Rejected</h2>'
                    '<p class="hint">Content-Type <code>' + str(ctype) +
                    "</code> is not an image.</p>"
                    '<a class="btn ghost" href="/">Back</a></div>'), 400

    # VULN V1: saved straight into the web root with no size/dimension cap
    # and no re-encoding. os.path.join + attacker filename also allows
    # traversal (e.g. ../../data/uploads/x).
    dest = os.path.join(UPLOAD_DIR, filename)
    f.save(dest)
    body = (
        '<div class="hero"><h1>Avatar uploaded ✓</h1>'
        '<p class="sub">Stored as <code>' + filename + "</code> in the web root.</p></div>"
        '<div class="card"><h2>What now?</h2>'
        '<p class="hint">Open the preview to render it, or view the raw file.</p>'
        '<a class="btn" href="/preview?file=' + filename + '">Preview caption</a> '
        '<a class="btn ghost" href="/uploads/' + filename + '">View raw file</a> '
        '<a class="btn ghost" href="/">Back to home</a></div>'
    )
    return page(body, title="Uploaded · PixelDrop")


@app.route("/preview")
def preview():
    name = request.args.get("file", "")
    path = os.path.join(UPLOAD_DIR, name)
    if not os.path.isfile(path):
        return page('<div class="card"><h2>Not found</h2>'
                    '<p class="hint">No such uploaded file.</p>'
                    '<a class="btn ghost" href="/">Back</a></div>'), 404

    with open(path, "rb") as fh:
        head = fh.read(512)
    # Decode leniently so a GIF89a header + text payload is readable.
    caption = head.decode("latin-1")

    # VULN V2: attacker-controlled file content is concatenated into a
    # template string and executed. Any {{ ... }} in the uploaded file runs.
    # (The styling around it is inert; the injection point is `caption`.)
    tpl = (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        "<title>Preview · PixelDrop</title><style>" + CSS + "</style></head><body>"
        + NAV + '<div class="wrap">'
        '<div class="hero"><h1>Avatar preview</h1>'
        '<p class="sub">Rendering the caption parsed from the uploaded file.</p></div>'
        '<div class="card"><h2>🖼️ ' + name + "</h2>"
        '<p class="muted">Caption:</p><div class="flow">' + caption + "</div>"
        '<p style="margin-top:16px"><img src="/uploads/' + name
        + '" width="160" style="border-radius:12px;border:1px solid var(--border)"'
        ' onerror="this.style.display=\'none\'"></p>'
        '<a class="btn ghost" href="/">Back to home</a></div></div>'
        + FOOTER + "</body></html>"
    )
    return render_template_string(tpl)


@app.route("/import")
def import_url():
    url = request.args.get("url", "")
    if not url:
        return page('<div class="card"><h2>Missing URL</h2>'
                    '<p class="hint">Provide a <code>url</code> to import.</p>'
                    '<a class="btn ghost" href="/">Back</a></div>'), 400
    try:
        # VULN V3: no scheme allowlist, no DNS/IP validation, no redirect
        # checks, no size cap. urllib happily opens file://, http://, ftp://.
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
            body = resp.read(1_000_000)
    except Exception as e:  # noqa: BLE001
        return page('<div class="card"><h2>Fetch error</h2>'
                    '<div class="flow">' + str(e) + "</div>"
                    '<a class="btn ghost" href="/">Back</a></div>'), 502

    # The fetched bytes are echoed back to the client (and would normally be
    # saved as the avatar), so file:// contents are disclosed directly.
    try:
        text = body.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        text = repr(body)
    out = (
        '<div class="hero"><h1>Imported content</h1>'
        '<p class="sub">Raw bytes fetched from <code>' + url + "</code></p></div>"
        '<div class="card"><h2>🔗 Response</h2>'
        '<div class="flow">' + text + "</div>"
        '<a class="btn ghost" href="/">Back to home</a></div>'
    )
    return page(out, title="Import · PixelDrop")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5001"))
    # Bind localhost by default (safe for bare-metal). In Docker set HOST=0.0.0.0
    # so the published port can reach the app inside the container.
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"[!] PixelDrop VULNERABLE app on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
