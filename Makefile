PYTHON ?= python3
.PHONY: test smoke
test:
	$(PYTHON) -m unittest discover -s tests -v
smoke:
	$(PYTHON) main.py --version
	$(PYTHON) main.py --system-info --no-rsyslog-detection
