# ARGUS Classification Report

- **Pytest Exit Code:** `0`
- **Rule Classifier Fixtures:** `80`

## Rule Classifier Precision / Recall / F1

| Type | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Crypto-Ransomware | 21 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| Locker Ransomware | 12 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| RaaS | 11 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| Modern / Double Extortion | 11 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| INSUFFICIENT_EVIDENCE | 25 | 0 | 0 | 1.0 | 1.0 | 1.0 |

## ML Baseline (Frozen Black-Box)

- **Confusion Matrix:** `{'tp': 0, 'fp': 0, 'tn': 9, 'fn': 3}`
- **Recall:** `0.0` | **FPR:** `0.0`

## Strict Xfails

| Test | Defect ID | Doc |
| --- | --- | --- |
| `test_c3_3_burst_window_sensitivity` | `F2.3/P2.2` | `docs/findings/folder_check_safe_verdict.md` |
