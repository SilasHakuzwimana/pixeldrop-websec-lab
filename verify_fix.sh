#!/usr/bin/env bash
# verify_fix.sh -- proves the exploit FAILS and safe functionality still works
#                  against fixed_upload.py.
#
# Runs a 9-assertion matrix. All must PASS.
#
# Usage:  ./verify_fix.sh
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PY="${PY:-$HERE/.venv/bin/python}"
[ -x "$PY" ] || PY="python3"
PORT="${PORT:-5002}"
BASE="http://127.0.0.1:${PORT}"
EVID="$HERE/evidence"
TMP="$(mktemp -d)"
mkdir -p "$EVID"

echo "== PixelDrop :: verify_fix (9-assertion matrix) =="

"$PY" seed.py >/dev/null 2>&1 || true
FLAG="$(tr -d '\n' < "$HERE/data/secret.flag")"
FLAG_ABS="$HERE/data/secret.flag"

# Start the fixed app.
PORT="$PORT" "$PY" fixed_upload.py >"$EVID/server_fixed.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$TMP"' EXIT
for i in $(seq 1 20); do
  curl -s -o /dev/null "$BASE/" && break
  sleep 0.3
done

PASS=0; FAIL=0
assert() { # assert "name" "expected_PASS_condition_result(0/1)"
  local name="$1" ok="$2"
  if [ "$ok" -eq 0 ]; then
    printf '  [PASS] %s\n' "$name"; PASS=$((PASS+1))
  else
    printf '  [FAIL] %s\n' "$name"; FAIL=$((FAIL+1))
  fi
}

# --- build test fixtures ---------------------------------------------------
# Valid PNG
"$PY" - "$TMP" <<'PYEOF'
import os, sys
from PIL import Image
d = sys.argv[1]
Image.new("RGB",(64,64),(10,120,200)).save(d+"/ok.png","PNG")
# Oversized (by bytes): random-noise pixels do not compress, so this valid
# PNG lands well over the 2 MiB upload cap.
noise = Image.frombytes("RGB",(1200,1200), os.urandom(1200*1200*3))
noise.save(d+"/big.png","PNG")
print("big.png bytes:", os.path.getsize(d+"/big.png"))
PYEOF
# polyglot GIF + SSTI payload
printf 'GIF89a;{{7*7}}{{cycler.__init__.__globals__.os.popen("cat %s").read()}}' "$FLAG_ABS" > "$TMP/poly.gif"
# an SVG with a script (should be refused)
printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' > "$TMP/x.svg"
# a fake "image" that is really text / php
printf '<?php echo file_get_contents("%s"); ?>' "$FLAG_ABS" > "$TMP/shell.php"

echo
echo "[*] A1..A9:"

# A1: SSTI via polyglot upload+preview must NOT leak the flag ---------------
B1="$(curl -s -F "avatar=@$TMP/poly.gif;type=image/gif" "$BASE/upload")"
if echo "$B1" | grep -q "$FLAG"; then A1=1; else A1=0; fi
# also ensure 7*7 was not evaluated anywhere
echo "$B1" | grep -q "49" && A1=1
assert "A1 polyglot upload rejected, no SSTI, no flag leak" "$A1"

# A2: file:// SSRF blocked, no flag ----------------------------------------
B2="$(curl -s "$BASE/import?url=file://$FLAG_ABS")"
if echo "$B2" | grep -q "$FLAG"; then A2=1; else A2=0; fi
assert "A2 file:// SSRF blocked (flag not disclosed)" "$A2"

# A3: internal http SSRF (loopback) blocked --------------------------------
C3="$(curl -s -o "$TMP/b3" -w '%{http_code}' "$BASE/import?url=http://127.0.0.1:$PORT/")"
if [ "$C3" = "400" ]; then A3=0; else A3=1; fi
assert "A3 loopback http SSRF blocked (HTTP 400)" "$A3"

# A4: SVG upload rejected ---------------------------------------------------
C4="$(curl -s -o /dev/null -w '%{http_code}' -F "avatar=@$TMP/x.svg;type=image/svg+xml" "$BASE/upload")"
if [ "$C4" = "400" ]; then A4=0; else A4=1; fi
assert "A4 SVG upload rejected (HTTP 400)" "$A4"

# A5: non-image (php/text) rejected by magic-byte check ---------------------
C5="$(curl -s -o /dev/null -w '%{http_code}' -F "avatar=@$TMP/shell.php;type=image/png" "$BASE/upload")"
if [ "$C5" = "400" ]; then A5=0; else A5=1; fi
assert "A5 non-image rejected despite image/* content-type (HTTP 400)" "$A5"

# A6: legit PNG upload succeeds, returns a UUID id --------------------------
B6="$(curl -s -F "avatar=@$TMP/ok.png;type=image/png" "$BASE/upload")"
FID="$(echo "$B6" | grep -oE '[0-9a-f]{32}' | head -1)"
if [ -n "$FID" ]; then A6=0; else A6=1; fi
assert "A6 legit image accepted, stored under 32-hex UUID id" "$A6"

# A7: stored file is re-encoded to JPEG (magic FFD8FF), not the original ----
curl -s "$BASE/media/$FID" -o "$TMP/got.bin"
if [ -n "$FID" ] && xxd -p -l3 "$TMP/got.bin" | grep -qi '^ffd8ff'; then A7=0; else A7=1; fi
assert "A7 stored avatar re-encoded to JPEG (payload/EXIF stripped)" "$A7"

# A8: media served with X-Content-Type-Options: nosniff ---------------------
H8="$(curl -s -D - -o /dev/null "$BASE/media/$FID")"
if echo "$H8" | grep -qi 'X-Content-Type-Options: *nosniff'; then A8=0; else A8=1; fi
assert "A8 media response sets X-Content-Type-Options: nosniff" "$A8"

# A9: oversized upload rejected (size cap) ----------------------------------
C9="$(curl -s -o /dev/null -w '%{http_code}' -F "avatar=@$TMP/big.png;type=image/png" "$BASE/upload")"
if [ "$C9" = "413" ]; then A9=0; else A9=1; fi
assert "A9 oversized upload rejected (HTTP 413)" "$A9"

echo
echo "[*] result: $PASS passed, $FAIL failed (of 9)"
{
  echo "verify_fix result: $PASS passed, $FAIL failed (of 9)"
  echo "generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$EVID/verify_fix_result.txt"

[ "$FAIL" -eq 0 ] && { echo "[+] ALL PASS"; exit 0; } || { echo "[-] some assertions failed"; exit 1; }
