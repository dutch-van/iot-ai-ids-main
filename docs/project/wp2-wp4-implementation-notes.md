# WP2 / WP4 Takeover — Implementation Notes

**Date:** 2026-12-29  
**Accountable lead:** Fateh (technical execution started; formal ownership unchanged)  
**Status:** implementation scaffold added; operational gates remain open.

## Repository audit findings

The team ZIP was an older snapshot: it contained the backend `FlowRecordInput` contract and CICIoT2023 audit manifests, but not the offline training pipeline, live-feature candidate, testbed scaffold, raw dataset, or frozen model bundles. Those existing components and local assets have now been ported/restored from the adjacent advanced checkout into this team working copy. All 309 CSV files match the dataset manifest, and the selected binary and family bundles match their baseline-manifest SHA-256 values. The ZIP has no Git history, so this is a local working copy rather than a branch or pull request.

The project backend input schema requires `schema_version`, `flow_id`, `timestamp`, `protocol`, `source`, `destination`, packet/byte counts, and a finite-valued `features` mapping. The model schema defines 39 features in a fixed order. A syntactically valid backend payload is not evidence that the feature values are semantically compatible with model training. Both frozen classifiers now load through the production loader and produce representative offline predictions in the dedicated Python 3.14.7 environment; the original SciPy/joblib versions are absent from the training metadata. See `docs/ml/model-runtime-validation.md`; the inherited Python 3.13.5/scikit-learn 1.8.0 environment still fails to deserialize them.

## WP2 work added

- Added `src/data_engineering/pcap_features.py`, a TShark-backed candidate PCAP/PCAPNG extractor.
- Uses the project's 39-feature order from `src/ml/schema.py`.
- Adds fixed-size, non-overlapping, per-conversation packet windows (default 10 packets).
- Emits CSV and optional backend-shaped JSONL records.
- Labels results `UNVERIFIED_CANDIDATE` and does not post to inference.
- Added detailed assumptions, unresolved feature semantics, and the required paired-PCAP/CSV acceptance procedure in `docs/data/live-feature-compatibility.md`.

**WP2 gate:** not passed. A paired Backdoor PCAP/CSV from a pinned public mirror has been reproduced with the mirror's reference feature function; the local CSV is byte-identical to the mirror CSV, and all 3,218 × 39 feature values match within `atol=2e-9` (`rtol=0`). The mirror's official CIC provenance is not independently verified. Source inspection found material differences between the reference implementation and the current live candidate, and no representative live capture has been evaluated. See `docs/data/live-feature-compatibility.md` for fingerprints, exact results, and divergences.

## WP2 reference reproduction follow-up (2026-12-30)

- The public mirror's `Feature_extraction.py` declares `ts` plus the exact ordered 39-feature model schema.
- Its generator splits PCAPs at 10 MB and computes sequential 10-row packet windows per chunk, retaining the final partial window. The Backdoor output contains 3,217 full windows and one 8-packet window.
- The generator script was not run as-is: it builds an unquoted shell command and deletes files in working directories, and `tcpdump` is unavailable. A safe local splitter preserved the packet records and followed the documented `tcpdump -C 10` size threshold before calling the original extraction function on each chunk.
- The current live candidate is not semantically equivalent: it groups bidirectional flows and differs in `Header_Length`, `IAT`, `Std`, `Variance`, and selected service indicators. Do not post its output to inference.

## WP4 work added

- Added an isolated Mosquitto Compose service, bound to `127.0.0.1:1883` on the host.
- Added deterministic synthetic device telemetry generation.
- Added bounded `normal` and `burst` MQTT publishing profiles. The burst profile is synthetic load/stress traffic, not a reproduction of a named attack.
- Added a loopback-only recon-like TCP connection-probe scenario over four fixed ports; it sends no payload and rejects non-loopback targets.
- Added a capture helper restricted to TCP ports 1883, 1884, 8883, and 8884 used by the broker and local probe scenario.

**WP4 gate:** not passed. The Docker CLI is available and the Compose file validates, but the Docker Desktop engine is not running; Mosquitto and TShark executables are unavailable. Broker startup, real testbed PCAP capture, and end-to-end extraction have not been operationally exercised here. The bounded burst and loopback-only recon-like probe are controlled test scenarios, not a full implementation of any named CICIoT2023 attack.

## Local validation commands

```bash
# Unit tests (does not require Docker, Mosquitto, or TShark)
python -m pytest tests/testbed -q

# Start the isolated broker

docker compose -f deployment/testbed/compose.yaml up -d

# Install the MQTT publisher dependency
python -m pip install -r deployment/testbed/requirements.txt

# In a second terminal, capture the broker traffic
sudo scripts/capture_testbed.sh any 120 captures/testbed-mqtt.pcapng

# Generate bounded synthetic device traffic
python -m deployment.testbed.simulator --count 200 --interval 0.25 --profile normal
python -m deployment.testbed.simulator --count 200 --interval 0.005 --profile burst
python -m deployment.testbed.scenarios --target 127.0.0.1

# Convert captured packets into candidate features (not yet model-approved)
python scripts/extract_live_features.py captures/testbed-mqtt.pcapng \
  --csv data/processed/testbed-candidate.csv \
  --jsonl data/processed/testbed-candidate.jsonl --window-size 10
```

The broker uses anonymous access only for this local development scaffold. Do not bind it to a non-loopback host address or expose it to an untrusted network. The Compose network is marked internal and the published host port is loopback-only.

## Validation performed in this workspace

- In the team working copy, `python -m pytest tests/backend tests/data tests/ml tests/testbed -q`: **32 passed** (one existing Starlette/httpx deprecation warning).
- Follow-up in the Python 3.14.7 runtime: `python -m pytest tests/backend -q`: **22 passed, 3 skipped**, including five real-model API integration cases using normal app startup, the selected frozen bundles, and in-memory SQLite. The optional PostgreSQL tests pass separately against an isolated PostgreSQL 18.1 database; the Compose Linux backend with PostgreSQL 16.16 also passed startup migration, real-model replay, restart persistence, concurrency, and failure-path checks.
- A non-finite feature initially exposed a `422` response-serialization bug because FastAPI echoed NaN in validation details. The app now emits sanitized validation details; this path returns `422` without echoing raw input. The test client uses Starlette's recommended `httpx2`.
- Testbed Compose configuration validation passed with `docker compose ... config -q`; the Docker engine itself is unavailable.
- The testbed parser tests use a stub TShark process; no real TShark extraction was run because TShark is not installed.
- Full frontend collection is blocked because Streamlit is not installed in this workspace.
- The restored raw data includes the CICIoT2023 Backdoor Malware PCAP/CSV reference pair. No representative PCAP captured from this local testbed is available, and no broker, live capture, or testbed end-to-end run is claimed.

## Remaining work

1. Start Docker Desktop, run the isolated broker, capture the controlled scenarios, and extract records; keep all traffic confined to the local testbed.
2. Independently verify the mirror's CIC provenance or obtain an official paired sample; then reconcile the live candidate with the reference semantics (or use a separate live model) and add regression fixtures before enabling inference.
3. Resolve any feature-semantic mismatches and choose a live windowing policy that does not depend on the unknown ground-truth label.
4. Keep live submission disabled until WP2 semantic approval. Real-model API persistence is verified with SQLite, direct PostgreSQL 18.1, and Compose PostgreSQL 16.16. Broader held-out model evaluation remains open.
5. Record measured packet loss, feature-window throughput, extraction latency, API latency, and dashboard alert latency separately for benchmark and live tests.

No WP2, WP4, WP7, or WP8 acceptance gate is declared passed by this scaffold alone.
