#!/usr/bin/env python3
"""
seed.py -- PixelDrop lab seeder.

Creates the unique per-instance flag at /data/secret.flag and prepares the
upload directories used by both the vulnerable and fixed apps.

The flag format is:  FLAG-<studentid1>-<studentid2>-<random>
(one id per team member; override with STUDENT_IDS="id1,id2,...")

The flag file is intentionally placed OUTSIDE the web root (in ./data, not
./static) and is NOT linked anywhere in the app. It can only be revealed by
successfully exploiting one of the two vulnerabilities:

  1. Jinja2 SSTI via the /preview feature (polyglot upload), or
  2. file:// SSRF via the /import feature.

Run:  python3 seed.py
"""
import os
import secrets

# Team members (one student id each). Override with STUDENT_IDS="id1,id2".
STUDENT_IDS = os.environ.get("STUDENT_IDS", "223001019,223004393")
IDS = [s.strip() for s in STUDENT_IDS.split(",") if s.strip()]
HERE = os.path.dirname(os.path.abspath(__file__))
# FLAG_PATH is overridable so the docker image can place it at /data/secret.flag
# (the path the assignment brief assumes); locally it defaults to ./data.
FLAG_PATH = os.environ.get("FLAG_PATH", os.path.join(HERE, "data", "secret.flag"))
DATA_DIR = os.path.dirname(FLAG_PATH)


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(os.path.join(HERE, "static", "uploads"), exist_ok=True)
    os.makedirs(os.path.join(DATA_DIR, "uploads"), exist_ok=True)

    if os.path.exists(FLAG_PATH) and os.environ.get("FORCE") != "1":
        with open(FLAG_PATH) as f:
            print(f"[=] Flag already exists: {f.read().strip()}")
        print("    (set FORCE=1 to regenerate)")
        return

    flag = "FLAG-" + "-".join(IDS) + "-" + secrets.token_hex(8)
    with open(FLAG_PATH, "w") as f:
        f.write(flag + "\n")
    # Flag is secret; make it readable by the server process but not world-advertised.
    os.chmod(FLAG_PATH, 0o640)

    print(f"[+] Wrote flag to {FLAG_PATH}")
    print(f"[+] Flag: {flag}")
    print(f"[+] Student IDs: {', '.join(IDS)}")


if __name__ == "__main__":
    main()
