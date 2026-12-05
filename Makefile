PY ?= python3
export PYTHONPATH := src

.PHONY: run test bench docker clean

# One command: simulate 20,000 calls, audit them, score vs ground truth, detect drift, write reports.
run:
	$(PY) -m voiceaudit run --calls 20000 --out out

test:
	$(PY) -m pytest -q

# Throughput/latency at the 100,000 calls/day scale (single run of 100k calls).
bench:
	$(PY) -m voiceaudit bench --calls 100000

docker:
	docker build -t yubi-voiceaudit . && docker run --rm yubi-voiceaudit

clean:
	rm -rf out .pytest_cache
