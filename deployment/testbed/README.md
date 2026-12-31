# Isolated IoT Testbed Scaffold

This development scaffold provides a local Mosquitto broker, synthetic telemetry publisher, a bounded loopback-only recon-like probe, and packet-capture instructions.

## Safety boundary

- Compose publishes the broker only on `127.0.0.1:1883`.
- The Docker network is marked `internal`.
- Anonymous MQTT access is for local development only; do not expose the broker to a LAN/WAN.
- The recon-like scenario can connect only to `127.0.0.1` or `::1` and only to the fixed ports `1883`, `1884`, `8883`, and `8884`. It sends no payload.
- The MQTT `burst` publisher is bounded synthetic application traffic. It is not a DDoS or exploit simulation.

## Start the broker

```bash
docker compose -f deployment/testbed/compose.yaml up -d
docker compose -f deployment/testbed/compose.yaml ps
```

## Generate benign telemetry and a bounded burst

Install the optional publisher dependency:

```bash
python -m pip install -r deployment/testbed/requirements.txt
```

Publish normal telemetry:

```bash
python -m deployment.testbed.simulator --count 200 --interval 0.25 --profile normal
```

Publish a bounded burst (up to 50 messages/second with the default interval):

```bash
python -m deployment.testbed.simulator --count 200 --interval 0.02 --profile burst
```

## Generate recon-like connection probes

Start the capture helper in another terminal, then run:

```bash
python -m deployment.testbed.scenarios --target 127.0.0.1
```

The probe logs whether each fixed local port accepts a TCP connection. It does not send application data or allow a remote target.

## Capture traffic

Install TShark and choose the interface carrying the local broker traffic (`lo`, `any`, or the appropriate Docker bridge interface):

```bash
sudo scripts/capture_testbed.sh any 120 captures/testbed.pcapng
```

The capture filter is restricted to the MQTT broker and the three other fixed recon-probe ports.

## Extract candidate features

```bash
python scripts/extract_live_features.py captures/testbed.pcapng \
  --csv data/processed/testbed-candidate.csv \
  --jsonl data/processed/testbed-candidate.jsonl \
  --window-size 10
```

The extractor is candidate-only. Its JSONL has the backend request shape, but must not be submitted to the frozen model until the acceptance procedure in [`docs/data/live-feature-compatibility.md`](../../docs/data/live-feature-compatibility.md) passes.

## Current validation status

The simulator and extraction unit tests run without Docker, Mosquitto, or TShark. Broker startup, real packet capture, and extraction from an actual testbed PCAP still require execution on a host with those tools installed.
