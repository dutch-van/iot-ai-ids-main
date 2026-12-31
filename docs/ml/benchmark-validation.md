# Frozen-model benchmark validation

## Status

**The provenance investigation is complete for the inspected local sources;
benchmark certification remains open.** The selected frozen bundles were
replayed against the currently restored CICIoT2023 files, but the regenerated
source-file split does not match the split summarized in either bundle's
saved evaluation report. Because the reports do not record the per-file split
assignments, it is not possible to establish that the replay's test files
were excluded from the frozen models' training data.

Keep the saved reports as historical benchmark evidence and the replay below
as diagnostic evidence only. Neither is a certified independent holdout
result. No frozen model or evaluation artifact was modified.

## Method and scope

- Bundles: `models/experiments/binary-rf-family-split/` and
  `models/artifacts/`, selected in [`baseline-manifest.json`](../../models/baseline-manifest.json).
- Runtime: Python 3.14.7, NumPy 2.6.0, pandas 3.1.2, scikit-learn 1.10.0.
- Input: 39 CICIoT2023 fixed-size packet-window features; 309 local CSV files.
- Replay: existing deterministic ingestion and source-CSV split pipeline;
  seed 42, 25,000-row-per-class-per-split cap, 50,000-row chunks. Preprocessors
  and classifiers were loaded from the frozen bundles; no model was trained.
- The binary split groups attack files by original family before collapsing
  labels to `Attack`. The family task uses the eight configured classes.

Both selected bundles' seven manifest-listed files match their recorded
SHA-256 hashes. This establishes artifact integrity, but does not establish
which source files were used for training or held-out evaluation.

## Recorded results and current replay

| Task / measure | Historical saved report | Diagnostic replay (non-independent) |
|---|---:|---:|
| Binary rows | 50,000 | 50,000 |
| Binary accuracy | 0.990160 | 0.990280 |
| Binary attack recall | 0.981040 | 0.981280 |
| Binary false-positive rate | 0.000720 | 0.000720 |
| Binary macro-F1 | 0.990159 | 0.990279 |
| Binary attack PR-AUC | 0.996614 | 0.996641 |
| Family rows | 155,859 | 155,859 |
| Family class coverage | 7/8 (0.875) | 7/8 (0.875) |
| Family accuracy | 0.674437 | 0.676034 |
| Family balanced accuracy | 0.633207 | 0.634630 |
| Family macro-F1 | 0.551740 | 0.553079 |
| Family weighted F1 | 0.667591 | 0.669310 |

The family false-positive rate, derived by treating any non-Benign prediction
for a Benign row as a false positive, is 0.186320 in both reports. The family
attack recall, derived by collapsing all non-Benign classes to Attack, is
0.795345 in both reports.

### Current replay: binary

Class order is Benign, Attack; confusion matrix rows are true labels and
columns are predicted labels:

```text
[[24982,    18],
 [  468, 24532]]
```

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| Benign | 0.981611 | 0.999280 | 0.990367 | 25,000 |
| Attack | 0.999267 | 0.981280 | 0.990192 | 25,000 |

### Current replay: eight-class family model

Class order is Benign, DDoS, DoS, Recon, Web-based, Brute Force, Spoofing,
Mirai. Confusion matrix rows are true labels and columns are predicted labels:

```text
[
  [20342,     0,     0,  2251, 1077, 1068,  262,     0],
  [    0, 16827,  8154,     3,    0,    0,    1,    15],
  [    0,  1629, 23353,     4,    0,    0,    1,    13],
  [ 8306,     0,     0, 12746, 1378, 1999,  571,     0],
  [ 1265,     0,     0,  1530, 1743,  771,  550,     0],
  [    0,     0,     0,     0,    0,    0,    0,     0],
  [17210,     0,     0,  1445,  538,  422, 5385,     0],
  [    0,     3,    25,     0,    0,    0,    2, 24970]
]
```

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| Benign | 0.431679 | 0.813680 | 0.564092 | 25,000 |
| DDoS | 0.911588 | 0.673080 | 0.774385 | 25,000 |
| DoS | 0.740613 | 0.934120 | 0.826187 | 25,000 |
| Recon | 0.708938 | 0.509840 | 0.593127 | 25,000 |
| Web-based | 0.368032 | 0.297491 | 0.329023 | 5,859 |
| Brute Force | 0 | 0 | 0 | 0 |
| Spoofing | 0.795186 | 0.215400 | 0.338978 | 25,000 |
| Mirai | 0.998880 | 0.998800 | 0.998840 | 25,000 |

Brute Force has one source CSV in the audited dataset and is training-only, so
there is no independent held-out score for that class.

## Split discrepancy

The regenerated split has the same 309 source files and the same number of
files per split/class as the saved summaries. The aggregate row count is also
unchanged: 46,776,700 raw rows across the three partitions. However, the
partition totals differ:

| Split | Saved raw rows | Current raw rows |
|---|---:|---:|
| Train | 32,925,972 | 32,723,073 |
| Validation | 6,574,657 | 6,701,868 |
| Test | 7,276,071 | 7,351,759 |

The difference is in the distribution of DDoS rows:

| Split | Saved DDoS rows | Current DDoS rows |
|---|---:|---:|
| Train | 23,952,561 | 23,749,662 |
| Validation | 4,719,068 | 4,846,279 |
| Test | 5,312,821 | 5,388,509 |

The DDoS total across partitions is 33,984,450 in both summaries. Thus, the
available evidence points to a changed effective file-to-split allocation,
not a change in the overall row total. The reports record aggregate counts,
not per-file names, hashes, or assignments, so the precise cause and overlap
with the frozen models' training files cannot be established. The modest
metric deltas are not merely rounding differences.

## Provenance search

The current 309 CSV files were checked against
[`data/manifests/ciciot2023_manifest.json`](../../data/manifests/ciciot2023_manifest.json):
all 309 file hashes and sizes match. This verifies the restored dataset
against that audit manifest. The manifest does not record split assignments,
and the frozen evaluation reports do not identify or hash the manifest they
used, so this does not prove the models were trained on this exact snapshot.

The available model manifests and evaluation reports contain seeds and
aggregate split counts, but no per-file split list. The earlier project copy's
WP3 experiment report records configurations and metrics, not file
assignments. The project ZIP contains no training logs or split-assignment
file, and the original manifest path (`D:\iot-ai-ids-main\data\raw`) is not present
in the current environment. No original assignment or training log was found
in the inspected copies, archive, or available session records.

**Conclusion:** the original per-file split provenance was not recovered.
The search is complete within the inspected local project copies, ZIP,
manifests, experiment records, and available session history; the original
training path is unavailable. Keep the original benchmark marked not
independently reproducible. Do not treat another regenerated split of these
files as proof of a disjoint test set.

## Targets and remaining gates

The tentative binary targets (attack recall at least 0.95 and FPR at most
0.05) are met by the replayed scores, but cannot be promoted to validated
holdout claims until split independence is established. The tentative
eight-class macro-F1 target of 0.80 is not met by either the saved report or
the replay.

To close the benchmark gate, recover the original per-file split assignment
and dataset snapshot/provenance, or use a separately versioned evaluation
protocol and data that can be verified as independent of training. Because
the frozen models' training file assignments are unknown, a new split of the
same files alone is not sufficient to certify their holdout performance. Any
newly trained candidate must use a split fixed and recorded before training
and a separate versioned artifact. Do not overwrite the frozen bundles.

This offline benchmark does not validate live-feature compatibility or
TShark/Mosquitto testbed operation. Live inference remains disabled pending
the separate feature-compatibility review. The original training SciPy and
joblib versions are also unknown; the recorded runtime is compatibility
evidence, not historical training provenance.
