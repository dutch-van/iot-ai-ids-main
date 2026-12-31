# CICIoT2023 Dataset Audit Summary

- **Dataset version:** `ciciot2023-raw`
- **Files scanned:** `309`
- **Columns detected:** `39` (label column: `None`)
- **Schema mismatches across files:** `0`
- **Total rows:** `46,776,700`
- **Valid rows:** `46,775,660`
- **Invalid rows (NaN / Inf / non-numeric / empty label):** `1,040`
- **Duplicate rows (within chunks):** `13,711,868`

## Label Distribution

| Label | Count |
| --- | ---: |
| `DDoS-ICMP_Flood` | 7,200,436 |
| `DDoS-UDP_Flood` | 5,412,169 |
| `DDoS-TCP_Flood` | 4,497,546 |
| `DDoS-PSHACK_FLOOD` | 4,094,727 |
| `DDoS-SYN_Flood` | 4,059,097 |
| `DDoS-RSTFINFLOOD` | 4,045,248 |
| `DDoS-SynonymousIP_Flood` | 3,598,100 |
| `DoS-UDP_Flood` | 3,072,883 |
| `DoS-TCP_Flood` | 2,671,363 |
| `DoS-SYN_Flood` | 2,028,791 |
| `Benign_Final` | 1,098,126 |
| `Mirai-greeth_flood` | 991,774 |
| `Mirai-udpplain` | 890,507 |
| `Mirai-greip_flood` | 751,589 |
| `DDoS-ICMP_Fragmentation` | 452,444 |
| `VulnerabilityScan` | 373,344 |
| `MITM-ArpSpoofing` | 307,542 |
| `DDoS-UDP_Fragmentation` | 286,895 |
| `DDoS-ACK_Fragmentation` | 285,045 |
| `DNS_Spoofing` | 178,893 |
| `Recon-HostDiscovery` | 134,377 |
| `Recon-OSScan` | 98,255 |
| `Recon-PortScan` | 82,283 |
| `DoS-HTTP_Flood` | 71,857 |
| `DDoS-HTTP_Flood` | 28,790 |
| `DDoS-SlowLoris` | 23,425 |
| `DictionaryBruteForce` | 13,064 |
| `BrowserHijacking` | 5,859 |
| `CommandInjection` | 5,409 |
| `SqlInjection` | 5,244 |
| `XSS` | 3,846 |
| `Backdoor_Malware` | 3,218 |
| `Recon-PingSweep` | 2,262 |
| `Uploading_Attack` | 1,252 |

## Training schema and representation

The CSV feature files contain 39 numeric features and no label column. The training pipeline derives labels from each file's parent folder and selects features in the canonical order defined in [`src/ml/schema.py`](../../src/ml/schema.py). It rejects missing or additional feature columns and drops rows with non-numeric, missing, or infinite values.

These records are fixed-size packet-window statistics, not interchangeable with arbitrary bidirectional network flows. The training pipeline splits by source CSV, samples in bounded chunks, and fits `StandardScaler` on training rows only. See the [ML training guide](../ml/training-guide.md) for the full policy and commands.
