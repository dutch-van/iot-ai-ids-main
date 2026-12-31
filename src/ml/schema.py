"""Frozen CICIoT2023 CSV feature schema and label taxonomy.

The benchmark CSV rows represent fixed-size packet-window statistics. They are
not interchangeable with arbitrary bidirectional-flow feature vectors.
"""

from __future__ import annotations

FEATURE_SCHEMA_VERSION = "1.0"
DATASET_VERSION = "ciciot2023-raw"

# Canonical ordering taken from the project's audited 309-file manifest.
FEATURES: tuple[str, ...] = (
    "Header_Length",
    "Protocol Type",
    "Time_To_Live",
    "Rate",
    "fin_flag_number",
    "syn_flag_number",
    "rst_flag_number",
    "psh_flag_number",
    "ack_flag_number",
    "ece_flag_number",
    "cwr_flag_number",
    "ack_count",
    "syn_count",
    "fin_count",
    "rst_count",
    "HTTP",
    "HTTPS",
    "DNS",
    "Telnet",
    "SMTP",
    "SSH",
    "IRC",
    "TCP",
    "UDP",
    "DHCP",
    "ARP",
    "ICMP",
    "IGMP",
    "IPv",
    "LLC",
    "Tot sum",
    "Min",
    "Max",
    "AVG",
    "Std",
    "Tot size",
    "IAT",
    "Number",
    "Variance",
)

FAMILY_ORDER: tuple[str, ...] = (
    "Benign",
    "DDoS",
    "DoS",
    "Recon",
    "Web-based",
    "Brute Force",
    "Spoofing",
    "Mirai",
)

WEB_BASED_LABELS = {
    "Backdoor_Malware",
    "BrowserHijacking",
    "CommandInjection",
    "SqlInjection",
    "Uploading_Attack",
    "XSS",
}
SPOOFING_LABELS = {"DNS_Spoofing", "MITM-ArpSpoofing"}
FINE_LABELS = {
    "Benign_Final",
    "Backdoor_Malware",
    "BrowserHijacking",
    "CommandInjection",
    "DDoS-ACK_Fragmentation",
    "DDoS-HTTP_Flood",
    "DDoS-ICMP_Flood",
    "DDoS-ICMP_Fragmentation",
    "DDoS-PSHACK_FLOOD",
    "DDoS-RSTFINFLOOD",
    "DDoS-SYN_Flood",
    "DDoS-SlowLoris",
    "DDoS-SynonymousIP_Flood",
    "DDoS-TCP_Flood",
    "DDoS-UDP_Flood",
    "DDoS-UDP_Fragmentation",
    "DNS_Spoofing",
    "DictionaryBruteForce",
    "DoS-HTTP_Flood",
    "DoS-SYN_Flood",
    "DoS-TCP_Flood",
    "DoS-UDP_Flood",
    "MITM-ArpSpoofing",
    "Mirai-greeth_flood",
    "Mirai-greip_flood",
    "Mirai-udpplain",
    "Recon-HostDiscovery",
    "Recon-OSScan",
    "Recon-PingSweep",
    "Recon-PortScan",
    "SqlInjection",
    "Uploading_Attack",
    "VulnerabilityScan",
    "XSS",
}


def normalize_raw_label(raw_label: str) -> str:
    """Normalize the dataset's folder name for benign traffic and validate it."""
    label = raw_label.strip()
    if label == "Benign":
        return label
    if label not in FINE_LABELS:
        raise ValueError(f"Unrecognized CICIoT2023 class folder: {raw_label!r}")
    if label == "Benign_Final":
        return "Benign"
    return label


def family_for_label(raw_label: str) -> str:
    """Map a fine-grained CICIoT2023 label to one of seven attack families."""
    label = normalize_raw_label(raw_label)
    if label == "Benign":
        return "Benign"
    if label.startswith("DDoS-"):
        return "DDoS"
    if label.startswith("DoS-"):
        return "DoS"
    if label.startswith("Mirai-"):
        return "Mirai"
    if label.startswith("Recon-") or label == "VulnerabilityScan":
        return "Recon"
    if label == "DictionaryBruteForce":
        return "Brute Force"
    if label in SPOOFING_LABELS:
        return "Spoofing"
    if label in WEB_BASED_LABELS:
        return "Web-based"
    raise ValueError(f"No attack-family mapping is defined for {raw_label!r}")


def target_label(raw_label: str, task: str) -> str:
    """Return the target for binary, family-level, or fine-grained training."""
    label = normalize_raw_label(raw_label)
    if task == "binary":
        return "Benign" if label == "Benign" else "Attack"
    if task == "family":
        return family_for_label(label)
    if task == "fine":
        return label
    raise ValueError(f"Unsupported classification task: {task!r}")


def ordered_classes(task: str, observed: set[str]) -> list[str]:
    """Return stable class ordering, keeping Benign at index zero when present."""
    if task == "binary":
        preferred = ["Benign", "Attack"]
    elif task == "family":
        preferred = list(FAMILY_ORDER)
    elif task == "fine":
        preferred = ["Benign"]
    else:
        raise ValueError(f"Unsupported classification task: {task!r}")

    ordered = [label for label in preferred if label in observed]
    ordered.extend(sorted(observed.difference(ordered)))
    return ordered


def classification_type(task: str) -> str:
    return {"binary": "binary", "family": "8-class", "fine": "34-class"}[task]
