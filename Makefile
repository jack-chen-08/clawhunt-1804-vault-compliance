PY ?= python3
DB ?= demo.db

.PHONY: test verify-audit scan eval demo retention

test:
	$(PY) -m pytest -q

eval:
	$(PY) -m redact.eval --json evidence/redact_eval.json

demo:
	$(PY) scripts/demo_db.py $(DB)

verify-audit: demo
	$(PY) verify/audit_chain.py $(DB) --rows

retention: demo
	$(PY) -c "from app.db import connect; from app.clock import Clock, iso; from app.kms import FileKMS; from app import retention; import datetime; from datetime import timezone; c=connect('$(DB)'); k=FileKMS('$(DB)'+'.keys.json'); print(retention.run(c,k,Clock()))"

scan:
	$(PY) -m bandit -r app redact verify scripts -q -f json -o evidence/bandit.json || true
	-$(PY) -m pip_audit -r requirements.txt --format json -o evidence/pip_audit.json
	$(PY) scripts/scan_repo.py
