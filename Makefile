# PixelDrop -- web security lab Makefile
# Usage: make help

PY        ?= .venv/bin/python
PIP       ?= .venv/bin/pip
VULN_PORT ?= 5001
FIX_PORT  ?= 5002

.PHONY: help venv seed run-vuln run-fixed exploit verify-exploit verify-fix verify evidence clean distclean

help:
	@echo "PixelDrop targets:"
	@echo "  make venv            create .venv and install requirements"
	@echo "  make seed            generate the per-instance flag"
	@echo "  make run-vuln        run the VULNERABLE app  (port $(VULN_PORT))"
	@echo "  make run-fixed       run the FIXED app       (port $(FIX_PORT))"
	@echo "  make exploit         run exploit against a running vulnerable app"
	@echo "  make verify-exploit  prove the exploit succeeds (vulnerable)"
	@echo "  make verify-fix      prove the exploit fails + 9-assertion matrix"
	@echo "  make verify          run both verification scripts"
	@echo "  make evidence        regenerate evidence/ transcript"
	@echo "  make clean           remove uploads + evidence (keep flag + venv)"
	@echo "  make distclean       remove venv, flag, uploads, evidence"

venv:
	python3 -m venv .venv
	$(PIP) install --quiet -r requirements.txt
	@echo "[+] venv ready"

seed:
	$(PY) seed.py

run-vuln:
	PORT=$(VULN_PORT) $(PY) vulnerable_upload.py

run-fixed:
	PORT=$(FIX_PORT) $(PY) fixed_upload.py

exploit:
	$(PY) exploit.py --base http://127.0.0.1:$(VULN_PORT) --path both

verify-exploit:
	./verify_exploit.sh

verify-fix:
	./verify_fix.sh

verify: verify-exploit verify-fix

evidence:
	./verify_exploit.sh > evidence/evidence.txt 2>&1 || true
	./verify_fix.sh >> evidence/evidence.txt 2>&1 || true
	@echo "[+] wrote evidence/evidence.txt"

clean:
	rm -f static/uploads/* data/uploads/* 2>/dev/null || true
	rm -f evidence/*.log evidence/*.txt 2>/dev/null || true
	@echo "[+] cleaned uploads + evidence"

distclean: clean
	rm -rf .venv data/secret.flag
	@echo "[+] removed venv + flag"
