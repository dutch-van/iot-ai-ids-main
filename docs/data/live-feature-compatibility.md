# Live PCAP Feature Extraction and Compatibility Status

**Status:** one Backdoor Malware PCAP/CSV pair from a pinned public mirror was reproduced successfully; the live candidate extractor has confirmed source-level mismatches and is **NOT APPROVED** for the frozen model. The mirror's official CIC provenance is not independently verified.  
**Schema target:** `src/ml/schema.py`, version `1.0`, 39 numeric features.  
**Extractor:** `src/data_engineering/pcap_features.py` (TShark-backed).

## Compatibility status

The reference `pcap2csv` source found in the pinned public mirror declares 40 columns, including `ts`; dropping `ts` gives the exact 39 feature names and ordering in `src/ml/schema.py`. Running that reference feature function on the mirror's Backdoor PCAP, with its 10 MB chunking behavior reproduced, matches the paired mirror CSV at every row and feature within an absolute tolerance of `2e-9` (`rtol=0`).

This is a one-sample reproduction against a third-party mirror, not independent proof of official CIC provenance and not a live-extractor parity result. The reference source reveals material differences from the current live candidate: the reference groups sequential packet rows within each 10 MB PCAP chunk, while the candidate groups bidirectional conversations. The candidate also differs on incomplete windows and several feature formulas/units (details below). Do not submit candidate records to the frozen model.

Sources:

- Neto et al., *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment*, Section 4 and Table 4: <https://pmc.ncbi.nlm.nih.gov/articles/PMC10346235/>
- Canadian Institute for Cybersecurity, CIC IoT Dataset 2023 data description and supplementary material: <https://www.unb.ca/cic/datasets/iotdataset-2023.html>
- Public mirror snapshot used for this reproduction: <https://huggingface.co/datasets/bencorn/CIC-IoT-2023/commit/dac6afc7c1f6242202abf6059932e4c4d166e662>

## Frozen model input schema

The exact ordered feature names are imported directly from `src/ml/schema.py`; the extractor does not rename or reorder them.

| Feature group | Features | Candidate unit / meaning |
|---|---|---|
| Header and network protocol | `Header_Length`, `Protocol Type`, `Time_To_Live` | Bytes of mean IP+transport header length; most frequent IP protocol number in the window; mean TTL/hop-limit. |
| Packet rate | `Rate` | Packets per second, computed as packet count divided by elapsed time between the first and last packet (with a small zero-duration guard). |
| TCP flag indicators | `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number`, `ece_flag_number`, `cwr_flag_number` | Fraction of packets in the window with the corresponding TCP flag set. |
| TCP flag counts | `ack_count`, `syn_count`, `fin_count`, `rst_count` | Number of packets in the window with the corresponding TCP flag set. |
| Application/service indicators | `HTTP`, `HTTPS`, `DNS`, `Telnet`, `SMTP`, `SSH`, `IRC`, `DHCP` | Boolean indicators inferred from source/destination port numbers; not deep application-payload classification. |
| Network/link protocol indicators | `TCP`, `UDP`, `ARP`, `ICMP`, `IGMP`, `IPv`, `LLC` | Boolean presence indicators in the window. |
| Packet-size statistics | `Tot sum`, `Min`, `Max`, `AVG`, `Std`, `Tot size` | Sum, minimum, maximum, mean, population standard deviation, and candidate mean packet size; byte-based. `Tot size` is ambiguous in the paper's prose and needs paired-data verification. |
| Timing and count | `IAT`, `Number` | Mean inter-arrival time in microseconds; number of packets in the window. |
| Directional size statistic | `Variance` | Candidate ratio: incoming packet-size variance divided by outgoing packet-size variance; zero when the denominator is zero. |

The definitions in the rightmost column describe the **current candidate implementation**, not a claim that every calculation is identical to the original CICIoT2023 preprocessing code. The public paper describes the feature concepts, but some implementation details remain under-specified for exact replication.

## Candidate extractor behavior

The current implementation:

1. Uses TShark to read PCAP or PCAPNG packet metadata.
2. Groups packets into bidirectional conversations using a canonicalized endpoint pair, transport protocol, and IP protocol number.
3. Emits non-overlapping windows of `N` packets per conversation. The default is `N=10`; this is an operational hypothesis, not proof of dataset parity.
4. Drops incomplete final windows by default. `--include-partial` can emit them for diagnostics, but such rows have a variable `Number` and should not be assumed benchmark-equivalent.
5. Writes a CSV with the 39 model features and packet/window metadata. It can also write JSONL records shaped like the backend `FlowRecordInput` contract.
6. Marks the output `UNVERIFIED_CANDIDATE` in its run summary. It does not submit records to `/predict`.

The JSONL source/destination metadata follows the first observed packet in each window. The candidate variance ratio uses a stable lexicographic endpoint order as its incoming/outgoing direction convention; this is not guaranteed to match the original dataset capture orientation.

The candidate supports packet metadata that TShark can dissect for IPv4, IPv6, TCP, UDP, ICMP, ARP, and LLC. It does not establish that every possible link type, tunnel, extension-header chain, or fragmented packet is handled with the same semantics as the original dataset pipeline. Service indicators are port-based heuristics.

## Commands

Install TShark/Wireshark CLI tools on the capture host, then run:

```bash
python scripts/extract_live_features.py captures/testbed.pcapng \
  --csv data/processed/testbed-candidate.csv \
  --jsonl data/processed/testbed-candidate.jsonl \
  --window-size 10
```

The resulting JSONL objects use the current backend request shape (`schema_version`, `flow_id`, `timestamp`, `protocol`, `source`, `destination`, `packets`, `bytes`, `features`). This shape check does **not** validate feature semantics.

## Required acceptance work before model inference

- Establish the source and licensing provenance of the mirrored PCAP and supplementary scripts, or obtain an independently verified official CIC pair.
- Reconcile the candidate's windowing and feature formulas with the reference implementation, or keep the candidate on a separate live schema/model path.
- Evaluate a representative live-testbed capture and protocol coverage; TShark was unavailable during this offline reference run.
- Decide and document a live windowing policy that does not depend on a ground-truth label unavailable at inference time.
- Add regression fixtures and obtain ML owner sign-off before any live records are posted to `/predict`.

Until those conditions pass, candidate output is for pipeline development and diagnostics only. Benchmark model scores must not be described as live-testbed performance.

## Backdoor Malware reproduction log

| Step | Verification | Status |
|---|---|---|
| Obtain PCAP/CSV and record provenance | Downloaded both from the same pinned Hugging Face snapshot. The CSV SHA-256 matches the existing local CSV; the PCAP SHA-256 matches the snapshot's LFS SHA-256. This confirms mirror-file identity, not independent official CIC provenance. | **Completed with provenance caveat** |
| Inspect supplementary extraction code | Audited `Feature_extraction.py`, `Generating_dataset.py`, and helper modules from that snapshot. Its declared `ts` plus 39 features matches the model's 39 ordered features after dropping `ts`. | **Completed** |
| Run reference extraction | Ran the original `Feature_extraction.pcap_evaluation` on each packet chunk. The original driver itself was not run: it invokes an unquoted shell command and deletes files in its working directories, and `tcpdump` is unavailable. A safe local splitter copied packet records unchanged and followed the documented `tcpdump -C 10` threshold behavior. | **Completed with driver caveat** |
| Compare regenerated and supplied CSV | 3,218 rows × 39 columns, identical column order and row order; all 125,502 numerical cells pass `rtol=0, atol=2e-9`. Maximum absolute difference is `1.862645149230957e-09`. | **Pass for this mirror pair** |
| Compare reference procedure with live candidate | Source audit found material differences in window grouping and several feature formulas/units. The candidate was not run numerically because TShark is unavailable. | **Live parity not established; candidate not approved** |

### Input and output fingerprints

| File | Size | SHA-256 | Verification |
|---|---:|---|---|
| `data/raw/Backdoor_Malware/Backdoor_Malware.pcap` | 10,544,806 bytes | `7b0a7cb3a9c569939526e3bc97e29ddfd1599e2c7af099b0e04d50ca8a4e3bd8` | Matches the Hugging Face LFS SHA-256 metadata |
| `data/raw/Backdoor_Malware/Backdoor_Malware.pcap.csv` | 664,577 bytes | `b076424c816ecf99f40d466f95a8ea4336c5077d4afdc05220fa26d528f4a06f` | Matches the pinned mirror CSV and existing audit manifest |
| `data/processed/ciciot2023-reference/Backdoor_Malware.reproduced.csv` | 667,381 bytes | `72da6c04849449a7e41b09f1d87c15a81daf0018d440ee84f644f8b4b4f7f34a` | Local regenerated output; ignored by Git |

The source snapshot is pinned to `dac6afc7c1f6242202abf6059932e4c4d166e662`. Downloaded source fingerprints: `Feature_extraction.py` SHA-256 `e64abadaac0eb08f3837f6e4dd36425b15eeac9d41406e55e95f07fc761addc4`; `Generating_dataset.py` SHA-256 `0a36338b1403700ecacb02d7fec5a195f9bd806fca75c8e0d855b967d484158f`. The public mirror's placement and matching hashes are evidence for this candidate pair, but no official CIC checksum was available to authenticate the mirror's provenance.

The reproduced CSV contains 3,217 full windows (`Number=10`) and one final partial window (`Number=8`). Running the reference feature function on the whole PCAP without the driver's 10 MB split produced an IAT mismatch of `1.6999244689900033e-05` at row 3,011; applying the chunk reset reduced the maximum difference to `1.862645149230957e-09`. Chunking is therefore part of the reference behavior, not an optional optimization.

The regenerated CSV differs from the mirror CSV only in floating-point values for `Std` (383 cells; max absolute difference `9.094947017729282e-13`) and `Variance` (661 cells; max `1.862645149230957e-09`). The comparison used no relative tolerance; `2e-9` is just above the largest observed absolute difference.

### Reference behavior and live-candidate differences

The reference generator runs `tcpdump -C 10`, invokes `Feature_extraction.pcap_evaluation` separately on each resulting PCAP chunk, then merges the chunk CSVs. Within each chunk, the feature code groups consecutive successfully parsed packet rows in capture order into windows of 10; it does not group by bidirectional flow. It retains the final partial window.

Confirmed differences from the current live candidate:

- **Windowing:** reference uses sequential packet windows per 10 MB chunk; candidate uses per-conversation bidirectional 5-tuple windows and drops partial windows by default.
- **`Header_Length`:** reference uses the TCP transport-header length (including TCP options) or fixed 8-byte UDP header, not IP-plus-transport header length.
- **`IAT`:** reference computes deltas for IPv4/ARP packet rows in seconds (zero at the start of each chunk and on rows outside that path), then averages each 10-row window. Candidate averages adjacent timestamps in microseconds and omits a first-packet delta.
- **`Std` / `Variance`:** reference uses Pandas sample standard deviation and sample variance over all frame lengths in a window. Candidate uses population standard deviation and a directional incoming/outgoing variance ratio.
- **Service indicators:** reference checks HTTP port 80 only, DHCP port pair 67/68, and IRC port 21; candidate uses broader port sets (including conventional IRC ports and any DHCP port 67/68).
- **`LLC`:** the reference helper's condition tests the truthy `type(...)` object, so it reports LLC present for every IPv4 packet reaching that helper. Candidate checks TShark LLC metadata.

These differences are sufficient to reject semantic equivalence for the current candidate, even though its names and ordering match. Keep the live-inference restriction in force; do not submit candidate output to the frozen model.
