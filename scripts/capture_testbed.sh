#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <interface> [duration-seconds] [output.pcapng]" >&2
  echo "Example: $0 any 120 captures/testbed-mqtt.pcapng" >&2
}

if [[ $# -lt 1 || $# -gt 3 ]]; then
  usage
  exit 2
fi

interface="$1"
duration="${2:-120}"
output="${3:-captures/testbed-$(date -u +%Y%m%dT%H%M%SZ).pcapng}"

if ! command -v tshark >/dev/null 2>&1; then
  echo "Error: tshark is required. Install Wireshark CLI tools first." >&2
  exit 127
fi

if ! [[ "$duration" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: duration must be a positive integer number of seconds." >&2
  exit 2
fi

mkdir -p "$(dirname "$output")"
echo "Capturing MQTT traffic on interface '$interface' for ${duration}s -> $output"
# The capture filter is intentionally limited to the local MQTT broker port.
tshark -i "$interface" -f 'tcp and (port 1883 or port 1884 or port 8883 or port 8884)' -a "duration:${duration}" -w "$output"
echo "Capture complete: $output"
