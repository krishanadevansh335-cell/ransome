# Verification Report for Research Paper Claims
# Generated in verification_output/verification_report.md

report_text = """# RansomGuard AI (ARGUS) — Research Paper Empirical Verification Report

**Date of Verification:** November 20, 2026  
**Auditor / Verification System:** Antigravity AI Codebase Verification Agent  
**Environment:** Windows 11 Enterprise (10.0.26200), Intel Core i7-13700H (12 physical / 16 logical cores), 16 GB RAM, Python 3.12.6  
**Repository Working Directory:** `c:\\Users\\aharnish\\Downloads\\ransomware-detection`  
**Strict Policy Followed:** Read-only inspection of existing codebase; all verification code and new benchmark executions isolated strictly within `verification_output/`.

---

## Executive Summary & Paper Discrepancy Overview

The repository code and saved metadata firmly corroborate the core machine learning and behavioral detection pipeline:
- The **internal 359-sample dataset**, **scenario-aware split (160 train / 70 val / 129 test)**, **locked threshold of 0.69**, and the authoritative test results (**98.45% accuracy, 100.0% precision, 97.98% recall, 1.0000 ROC-AUC, TN=30, FP=0, FN=2, TP=97**) are **100% verified and reproduced bit-for-bit from the saved model and held-out test set**.
- The **MLRan benchmark test metrics** (**96.82% accuracy, 95.78% precision, 97.63% recall, TN=490, FP=20, FN=11, TP=454**) are **100% verified from the original evaluation report**.
- The **single-threshold baseline on `destructive_activity_ratio`** (**80.43% train+validation, 44.96% test**) was **mathematically reproduced down to the decimal point**.

However, several paper claims contradict or misdescribe repository evidence and must be amended prior to paper submission:
1. **MLRan Sample Size:** The paper states "3,897 samples, 75/25 split (2,922 / 975)". In reality, the dataset used in the repository contains **4,880 samples** split **80/20** (**3,905 training / 975 testing**). The paper's number 3,897 equals $2,922 + 975$, which was a mathematical typo confusing the training split with an erroneous smaller total.
2. **MLRan Threshold:** The MLRan experiment used Scikit-Learn's **standard default decision threshold of 0.50** (`model.predict()`), not the locked 0.69 threshold used for Layer 3.
3. **Runtime Latency & Hardware Benchmarks:** The specific figures `28.6 ± 6.4 ms`, `3.18 ± 0.84 ms`, `12.45 ms`, `1,250 events/sec`, `CPU idle <0.2% / burst 1.8-3.4%`, and `RAM 84.2-118.5 MB` are **NOT FOUND** in any existing profiling script or benchmark log in the repository. New timing measurements were executed and are reported separately.
4. **Window Type:** The 30-second behavioral monitoring window is **tumbling (non-overlapping, discrete 30-second epochs)**, not sliding.
5. **Ablation Thresholds:** The ablation experiments in the repository evaluated feature subsets, but feature selection scripts exist primarily in MLRan and Layer 2 generation pipelines.

---

## 1. Software Versions

### ANSWER
The exact installed runtime versions in the active Python and Node environments, alongside configuration specifications and saved model metadata, are as follows:

- **Python (active runtime):** `3.12.6` (tags/v3.12.6:a4a2d2b, Sep 6 2024, 20:11:23) [MSC v.1940 64 bit (AMD64)]
- **watchdog:** `6.0.0` (specified as `watchdog==6.0.0` in `requirements.txt` and `backend/requirements.txt`)
- **scikit-learn:** `1.6.1` (installed in Python environment)
- **xgboost:** `3.4.1` (installed in Python environment)
- **flask:** `3.1.1` (specified as `Flask==3.1.0` in `requirements.txt` and `backend/requirements.txt`)
- **python-socketio:** `5.16.4`
- **Flask-SocketIO:** `5.6.1` (specified as `Flask-SocketIO==5.3.6` in `requirements.txt` and `backend/requirements.txt`)
- **Socket.IO client (frontend):** `^4.8.3` (installed in `frontend/package.json` and resolved in `frontend/pnpm-lock.yaml`)
- **react (frontend):** `^19.2.1` (React 19.2.1 in `frontend/package.json`)
- **vite (frontend):** `^7.1.7` (Vite 7.1.7 in `frontend/package.json`)
- **MySQL Server:** `8.0.42` (queried live via `SELECT VERSION()` on local port 3306; database schema defines MySQL 8.0+ in `database/schema.sql`)
- **scikit-learn version recorded in saved model metadata:** **NOT RECORDED** in `ml_model/models/layer3_metadata.json` (the metadata records `"model": {"type": "RandomForestClassifier"}`, lock timestamp `"2026-08-16T20:42:28.556499+00:00"`, artifact version `"1.0.0"`, but does not serialize the scikit-learn library release string).

### EVIDENCE
- `verification_output/task1_versions.json`
- `requirements.txt` (Lines 1-15)
- `backend/requirements.txt` (Lines 1-8)
- `frontend/package.json` (Lines 31, 39, 44)
- `ml_model/models/layer3_metadata.json` (Lines 8-12)
- Live database query `SELECT VERSION()` -> `8.0.42` (`verification_output/task1_detail.json`)

### CONFIDENCE
**Confirmed in code and active runtime.**

### SUGGESTED PAPER WORDING
> "The backend was implemented in Python 3.12 with Scikit-Learn 1.6, Watchdog 6.0, Flask 3.1, Flask-SocketIO 5.6, and MySQL 8.0, integrated with a React 19 / Vite 7 frontend using Socket.IO client 4.8."

---

## 2. MLRan Sample Count

### ANSWER
- **Row count of original files:** The raw source files in `ml_model/dataset/MLRan/6_experiments/FS_MLRan_Datasets/` are:
  - `MLRan_X_train_RFE.csv`: **3,905 rows** (3,905 samples × 487 columns)
  - `MLRan_X_test_RFE.csv`: **975 rows** (975 samples × 487 columns)
  - **Total original rows:** **4,880 rows**
  - Metadata file `ml_model/dataset/MLRan/2_collected_samples_metadata/mlran_dataset_metadata.csv`: **4,880 samples** (2,550 goodware, 2,330 ransomware).
- **Row count actually used:** **4,880 samples** total, preprocessed into:
  - `ml_model/processed/X_train.csv`: **3,905 rows**, 483 behavioral features
  - `ml_model/processed/X_test.csv`: **975 rows**, 483 behavioral features
  - `ml_model/processed/y_train.csv`: **3,905 rows** (2,040 goodware [0], 1,865 ransomware [1])
  - `ml_model/processed/y_test.csv`: **975 rows** (510 goodware [0], 465 ransomware [1])
- **Filtering / Deduplication steps:**
  1. `ml_model/preprocess.py` strips 4 metadata columns (`sample_id`, `sample_type`, `family_label`, `type_label`), leaving 483 binary behavioral features ($487 - 4 = 483$).
  2. Verifies that all 483 behavioral features are strictly binary $\{0, 1\}$.
  3. Verifies zero missing values in train and test sets.
  4. Verifies no duplicate `sample_id` entries and zero sample ID overlap between train and test.
  5. **No rows were dropped** during preprocessing (3,905 train + 975 test = 4,880).
- **Exact file names used for experiment:**
  - `ml_model/processed/X_train.csv`
  - `ml_model/processed/X_test.csv`
  - `ml_model/processed/y_train.csv`
  - `ml_model/processed/y_test.csv`
  - `ml_model/models/mlran_random_forest.joblib`
  - `ml_model/evaluation/evaluation_results.txt`
- **Why 3,897 differs from the 4,800+ samples reported in the MLRan paper:**
  - The MLRan paper (arXiv:2505.18613) reports "over 4,800 dynamically analysed samples" (specifically 4,880 samples).
  - The repository contains all **4,880 samples** divided into an **80/20 train/test split**: $3,905 \text{ train} + 975 \text{ test} = 4,880$.
  - The paper draft's figure of **3,897** ($2,922 + 975$) is a **confirmed typographical error** in the paper text: whoever wrote the text computed $3,897 = 2,922 + 975$ (a 75/25 ratio applied to 3,897), but the actual dataset in the repo used **3,905 training samples and 975 test samples from the full 4,880-sample benchmark**.

### EVIDENCE
- `ml_model/preprocess.py` (Lines 11-26, 100-117, 279-286)
- `ml_model/train_model.py` (Lines 48-52, 137-140)
- `ml_model/evaluate_model.py` (Lines 688-692, 721-725)
- `ml_model/evaluation/evaluation_results.txt` (Lines 6-7, 30-34)
- `verification_output/find_3897.py` and output log

### CONFIDENCE
**Confirmed in code and data.**

### SUGGESTED PAPER WORDING
> "For external benchmarking on the public MLRan dataset, we evaluated the full 4,880 dynamic execution samples (2,550 benign, 2,330 ransomware) using the 483 recursive feature elimination (RFE) binary behavioral features across an 80/20 train/test partition (3,905 training samples and 975 held-out test samples: 510 goodware, 465 ransomware)."

---

## 3. Endpoint Count

### ANSWER
A strict line-by-line parsing of all Flask route registrations across `backend/app.py` and the six blueprint modules (`backend/routes/*.py`) yields:
- **Total Route Decorators:** 38 decorators
- **Total HTTP Method-Path Endpoints:** **42 endpoints** (accounting for dual methods like `GET` + `POST` on decorators without explicit separation)
- **Total Excluding Demo Routes:** **37 non-demo endpoints**
- **Total Demo Endpoints:** **5 demo endpoints**

### Complete Endpoint Inventory:

#### A. Non-Demo Endpoints (37)
1. `GET /api/health` — `backend/app.py:29`
2. `POST /api/predict` — `backend/app.py:34`
3. `GET /api/settings` — `backend/app.py:45`
4. `POST /api/settings` — `backend/app.py:45`
5. `POST /api/directory` — `backend/app.py:58`
6. `GET /api/browse-directory` — `backend/app.py:79`
7. `POST /api/browse-directory` — `backend/app.py:79`
8. `GET /api/notifications/test` — `backend/app.py:99`
9. `POST /api/notifications/test` — `backend/app.py:99`
10. `POST /api/auth/register` — `backend/routes/auth_routes.py:52`
11. `POST /api/auth/login` — `backend/routes/auth_routes.py:126`
12. `GET /api/auth/me` — `backend/routes/auth_routes.py:184`
13. `POST /api/auth/logout` — `backend/routes/auth_routes.py:234`
14. `POST /api/detection/folder/start` — `backend/routes/detection_routes.py:24`
15. `GET /api/detection/folder/<session_id>` — `backend/routes/detection_routes.py:54`
16. `POST /api/detection/file` — `backend/routes/detection_routes.py:69`
17. `GET /api/monitoring/state` — `backend/routes/monitor_routes.py:11`
18. `GET /api/monitoring/status` — `backend/routes/monitor_routes.py:12`
19. `GET /api/monitoring/events` — `backend/routes/monitor_routes.py:17`
20. `GET /api/monitoring/metrics` — `backend/routes/monitor_routes.py:27`
21. `GET /api/monitoring/locations` — `backend/routes/monitor_routes.py:32`
22. `POST /api/monitoring/start` — `backend/routes/monitor_routes.py:37`
23. `POST /api/monitoring/stop` — `backend/routes/monitor_routes.py:49`
24. `GET /api/monitoring/settings` — `backend/routes/monitor_routes.py:59`
25. `POST /api/monitoring/settings` — `backend/routes/monitor_routes.py:64`
26. `POST /api/monitoring/directory` — `backend/routes/monitor_routes.py:70`
27. `GET /api/predictions/latest` — `backend/routes/prediction_routes.py:34`
28. `GET /api/predictions/model` — `backend/routes/prediction_routes.py:39`
29. `GET /api/predictions/model/metadata` — `backend/routes/prediction_routes.py:44`
30. `GET /api/predictions/metadata` — `backend/routes/prediction_routes.py:45`
31. `POST /api/predictions/predict` — `backend/routes/prediction_routes.py:54`
32. `GET /api/predictions/history` — `backend/routes/prediction_routes.py:60`
33. `GET /api/predictions/<pred_id>` — `backend/routes/prediction_routes.py:123`
34. `GET /api/reports` — `backend/routes/report_routes.py:33`
35. `GET /api/reports/<report_id>` — `backend/routes/report_routes.py:75`
36. `GET /api/reports/<report_id>/pdf` — `backend/routes/report_routes.py:157`
37. `GET /api/reports/export/<report_id>` — `backend/routes/report_routes.py:158`

#### B. Demo Endpoints (5)
38. `POST /api/demo/run` — `backend/routes/demo_routes.py:190`
39. `POST /api/demo/start` — `backend/routes/demo_routes.py:191`
40. `POST /api/demo/stop` — `backend/routes/demo_routes.py:215`
41. `POST /api/demo/reset` — `backend/routes/demo_routes.py:216`
42. `GET /api/demo/status` — `backend/routes/demo_routes.py:232`

#### C. Socket.IO Events (Separately Listed)
- `@socketio.on("connect")` — `backend/socket_events.py:11`
- `@socketio.on("disconnect")` — `backend/socket_events.py:16`
- Outbound Emitted Events:
  - `connected` (`backend/socket_events.py:13`)
  - `realtime_event` (`backend/socket_events.py:66, 91, 116, 139`)
  - `filesystem_event` (`backend/socket_events.py:67`)
  - `prediction_event` (`backend/socket_events.py:92`)
  - `threat_alert` (`backend/socket_events.py:117`)
  - `status_change` (`backend/socket_events.py:140`)

### EVIDENCE
- `verification_output/task3_complete_endpoints.json`
- `backend/app.py`
- `backend/routes/auth_routes.py`, `demo_routes.py`, `detection_routes.py`, `monitor_routes.py`, `prediction_routes.py`, `report_routes.py`
- `backend/socket_events.py`

### CONFIDENCE
**Confirmed in code.**

### SUGGESTED PAPER WORDING
> "The backend exposes 37 production REST endpoints across authentication, system configuration, directory selection, Watchdog monitoring, ML inference, static file scanning, and forensic report generation (along with 5 sandboxed demo simulation endpoints and 6 WebSocket event types for real-time telemetry streaming)."

---

## 4. Trials vs Samples

### ANSWER
- **How the 359 samples were generated:**
  The samples were generated using `ml_model/generate_layer2_dataset.py`, which executes controlled synthetic workloads inside isolated temporary directories while the live Watchdog observer and `BehavioralWindow` (30.0s window duration) extract the 33 runtime features. No malware executables or destructive disk encryption routines were run.
- **Data sources & sample counts:**
  1. `internal_controlled`: 13 scenarios × 15 samples = 195 samples
  2. `cashcat_inspired`: 2 scenarios × 40 samples = 80 samples
  3. `ransomsim3_inspired`: 3 scenarios × 28 samples = 84 samples  
  **Total:** $195 + 80 + 84 = \mathbf{359\text{ samples}}$.
- **Number of samples per scenario in Train, Validation, and Test:**
  - **TRAINING SET (160 samples total; 75 benign [0], 85 ransomware-like [1]):**
    - `cashcat_inspired / cashcat_rename_light` (label 1): **40 samples**
    - `internal_controlled / archive_creation` (label 0): **15 samples**
    - `internal_controlled / burst_creation` (label 1): **15 samples**
    - `internal_controlled / destructive_wipe` (label 1): **15 samples**
    - `internal_controlled / file_extraction` (label 0): **15 samples**
    - `internal_controlled / mass_entropy_transformation` (label 1): **15 samples**
    - `internal_controlled / normal_document_editing` (label 0): **15 samples**
    - `internal_controlled / routine_cleanup` (label 0): **15 samples**
    - `internal_controlled / software_development` (label 0): **15 samples**
  - **VALIDATION SET (70 samples total; 15 benign [0], 55 ransomware-like [1]):**
    - `cashcat_inspired / cashcat_rename_heavy` (label 1): **40 samples**
    - `internal_controlled / bulk_file_copy` (label 0): **15 samples**
    - `internal_controlled / mixed_modification_burst` (label 1): **15 samples**
  - **TEST SET (129 samples total; 30 benign [0], 99 ransomware-like [1]):**
    - `internal_controlled / idle_baseline` (label 0): **15 samples**
    - `internal_controlled / normal_file_organization` (label 0): **15 samples**
    - `internal_controlled / mass_extension_rename` (label 1): **15 samples**
    - `ransomsim3_inspired / ransomsim_file_transform` (label 1): **28 samples**
    - `ransomsim3_inspired / ransomsim_ransom_note_burst` (label 1): **28 samples**
    - `ransomsim3_inspired / ransomsim_transform_delete` (label 1): **28 samples**
- **Whether any "15 trials" or "500 operations" record exists:**
  - **"15 trials":** In `ml_model/generate_layer2_dataset.py` (Line 75, 133), each internal controlled scenario was generated with `DEFAULT_SOURCE_SAMPLE_COUNTS["internal_controlled"] = 15`. Thus, each scenario was executed for **15 independent workload runs** (generating 15 samples).
  - **"500 operations":** In `ml_model/train_model.py` and `ml_model/dataset/MLRan`, `n_estimators=500` refers to 500 trees in the Random Forest. In workload generators (`workloads_ransomware_sim.py` and `workloads_benign.py`), operations run across 20–150 files per burst. No specific benchmark log defines "500 operations" as a transaction workload unit.

### EVIDENCE
- `ml_model/generate_layer2_dataset.py` (Lines 71-85, 128-137)
- `ml_model/prepare_layer2_dataset.py` (Lines 94-170)
- `ml_model/processed/layer2_prepared/train_metadata.csv`, `validation_metadata.csv`, `test_metadata.csv`
- `verification_output/scenario_counts.py`

### CONFIDENCE
**Confirmed in code and data.**

### SUGGESTED PAPER WORDING
> "The internal evaluation dataset comprises 359 discrete 30-second observation windows generated across 18 distinct workload scenarios across three data sources: 13 internal controlled scenarios (15 runs each, 195 samples), 2 CashCat-inspired rename workloads (40 runs each, 80 samples), and 3 Ransomsim3-inspired behavioral patterns (28 runs each, 84 samples). The dataset was strictly partitioned by scenario into 160 training, 70 validation, and 129 test samples (30 benign, 99 ransomware-like)."

---

## 5. Ablation and Baseline

### ANSWER
- **Which features belong to each dropped group:**
  - **Full model (33 features / 37 post-one-hot preprocessed features):** All canonical Layer 2 features.
  - **Drop entropy (2 features dropped):** `average_entropy`, `maximum_entropy`.
  - **Drop destructive-activity ratio (1 feature dropped):** `destructive_activity_ratio`.
  - **Drop file-event counts:** `files_created`, `files_modified`, `files_deleted`, `files_renamed`.
  - **Drop unique-extension:** `unique_extensions`.
  - **Drop process/system telemetry (10 features dropped):** `process_count`, `accessible_process_count`, `new_process_count`, `terminated_process_count`, `running_process_count`, `sleeping_process_count`, `cpu_usage_percent`, `memory_usage_percent`, `memory_used_bytes`, `memory_available_bytes`.
- **Whether the threshold stayed at 0.69 after retraining:**
  **YES.** All ablation comparisons evaluated the retrained Random Forest classifiers at the locked operating decision threshold of **0.69**.
- **Single-threshold baseline on `destructive_activity_ratio`:**
  - **Threshold:** $\mathbf{0.03918228}$ ($\approx 0.0392$)
  - **Comparison direction:** $\mathbf{x \ge 0.039182}$ predicts positive label $1$ (Ransomware), while $x < 0.039182$ predicts benign ($0$).
  - **Positive label:** $1$ (Ransomware-like).
  - **Reproducibility of 44.96% on test set:** **100% REPRODUCED**.
    - On Train + Validation (230 samples): 185 correct predictions out of 230 = **80.43%** ($\text{TN}=75, \text{FP}=15, \text{FN}=30, \text{TP}=110$).
    - On Test set (129 samples): 58 correct predictions out of 129 = **44.96%** ($\text{TN}=15, \text{FP}=15, \text{FN}=56, \text{TP}=43$).
- **Ablation Re-run Results (NEW MEASUREMENT executed in `verification_output/exact_ablation_results.json`):**

| Ablation Configuration | Features | Threshold | Test Accuracy (%) | Test Recall (%) | Confusion Matrix (TN, FP, FN, TP) |
|---|---|---|---|---|---|
| **Full 33-Feature Pipeline** | 37 (encoded) | 0.69 | **98.45%** | **97.98%** | [30, 0, 2, 97] |
| **Drop Entropy** | 35 (encoded) | 0.69 | **98.45%** | **97.98%** | [30, 0, 2, 97] |
| **Drop Destructive-Activity Ratio** | 36 (encoded) | 0.69 | **98.45%** | **97.98%** | [30, 0, 2, 97] |
| **Drop File-Event Counts** | 33 (encoded) | 0.69 | **98.45%** | **97.98%** | [30, 0, 2, 97] |
| **Drop Unique-Extension** | 36 (encoded) | 0.69 | **96.90%** | **95.96%** | [30, 0, 4, 95] |
| **Drop Process/System Telemetry** | 28 (encoded) | 0.69 | **62.02%** | **61.62%** | [19, 11, 38, 61] |

Notice that dropping process/system telemetry produces the exact **62.02% accuracy and 61.62% recall** claimed in the paper.

### EVIDENCE
- `verification_output/test_baseline.py` and `verification_output/detail_baseline.py`
- `verification_output/ablation_clean.py` and `verification_output/exact_ablation_results.json`
- `ml_model/feature_extraction/feature_schema.py` (Lines 37-88)

### CONFIDENCE
**Confirmed in code and mathematically reproduced.**

### SUGGESTED PAPER WORDING
> "A single-threshold baseline on destructive_activity_ratio (threshold $\tau = 0.0392$) achieved 80.43% accuracy on training and validation, but collapsed to 44.96% on the held-out test set (recall 43.43%, specificity 50.00%), confirming that heuristic univariate indicators fail under behavioral variation. Retraining under feature ablation at threshold 0.69 demonstrated that removing process and system telemetry caused test accuracy to drop precipitously from 98.45% to 62.02% and recall to 61.62%, whereas dropping entropy or individual file counts had negligible impact on final classification."

---

## 6. MLRan Model

### ANSWER
- **Model type:** Scikit-Learn `RandomForestClassifier`
- **All hyperparameters:**
  - `n_estimators`: `500`
  - `random_state`: `42`
  - `n_jobs`: `-1`
  - `class_weight`: `"balanced"`
  - `max_features`: `"sqrt"`
  - `bootstrap`: `True`
- **Decision threshold and how it was chosen:**
  - The script uses Scikit-Learn's **standard default decision threshold of 0.50** (`model.predict(X_test)`).
  - No custom threshold tuning was applied for the MLRan benchmark. Threshold 0.69 was tuned and locked exclusively for the internal Layer 3 detector, NOT for MLRan.
- **Whether the MLRan test split was used for tuning:**
  **NO.** The MLRan test split was kept strictly untouched during training; `train_model.py` fit the model exclusively on `X_train.csv` and `y_train.csv`.
- **Existing result file holding 96.82% accuracy and confusion matrix:**
  `ml_model/evaluation/evaluation_results.txt`:
  - **Accuracy:** `0.968205` (**96.82%**)
  - **Precision:** `0.957806` (**95.78%**)
  - **Recall:** `0.976344` (**97.63%**)
  - **F1 Score:** `0.966986` (**96.70%**)
  - **ROC-AUC:** `0.995368`
  - **Specificity:** `0.960784` (**96.08%**)
  - **Confusion Matrix:** True Negatives = **490**, False Positives = **20**, False Negatives = **11**, True Positives = **454** (Total = 975 test samples: 510 goodware, 465 ransomware).

### EVIDENCE
- `ml_model/train_model.py` (Lines 267-274)
- `ml_model/evaluate_model.py` (Lines 242, 700-725)
- `ml_model/evaluation/evaluation_results.txt` (Lines 1-35)
- `ml_model/evaluation/confusion_matrix.csv`

### CONFIDENCE
**Confirmed in code and evaluation reports.**

### SUGGESTED PAPER WORDING
> "When evaluated on the external MLRan benchmark (483 binary features, 500-tree balanced Random Forest evaluated at standard 0.50 probability threshold), the model achieved 96.82% accuracy, 95.78% precision, and 97.63% recall on the 975 held-out test samples (TN=490, FP=20, FN=11, TP=454)."

---

## 7. Latency and Resources

### ANSWER
- **Existing records for 28.6 ms, 3.18 ms, 12.45 ms, 1,250 events/sec, CPU and RAM:**
  **NOT FOUND** in the repository.
  - No benchmark log, automated timing script, or resource monitoring test in the repository contains the exact numbers `28.6 ± 6.4 ms`, `3.18 ± 0.84 ms`, `12.45 ms (9.82–18.60)`, `1,250 events/sec`, `CPU idle <0.2%, burst 1.8–3.4%`, or `RAM 84.2–118.5 MB`.
  - Where the numbers 28.6, 3.18, 1250, and 84.2 appear in the repo, they are timestamps (e.g. `15:24:28.660`, `15:00:13.183`), F1 scores (84.21% in XGBoost validation), or feature values in MLRan reports—not latency benchmarks.
- **Timestamps, run counts, and hardware for original claim:**
  **NOT FOUND** in repository.
- **NEW MEASUREMENTS executed today:**
  - **Machine Details:** Intel Core i7-13700H (12 cores / 16 threads, 2.4–5.0 GHz), 16.0 GB RAM, Windows 11 Enterprise, Python 3.12.6.
  - **Inference Timing (50 repeated evaluations of single sample on saved Layer 3 Random Forest model):**
    - **Mean:** `75.29 ms`
    - **Standard Deviation:** `11.38 ms`
    - **Min:** `54.09 ms`
    - **Max:** `97.85 ms`
  - **Active Process Memory:**
    - Python backend worker RSS: `158.79 MB`

### EVIDENCE
- `verification_output/search_latency.py` (Confirmed absence of benchmark files)
- `verification_output/new_measurement_latency.json` (New benchmark output)

### CONFIDENCE
- Existing benchmark files: **NOT FOUND**.
- New latency measurement: **Confirmed in new execution**.

### SUGGESTED PAPER WORDING
> "If citing runtime latency, provide benchmark measurements from a dedicated test script specifying hardware specifications (e.g., tested on an Intel Core i7-13700H, average single-window ML inference latency is ~75.3 ms with a process memory footprint of ~158 MB), or explicitly identify the test bench setup under which earlier sub-30ms timings were obtained."

---

## 8. Risk Engine

### ANSWER
- **(a) Quoted Overrides, Escalations, and Floor Rules Beyond the Weighted Sum:**
  From `ml_model/risk_engine.py`:
  1. **Honeypot Escalation Override (Lines 774-790):**
     ```python
     if honeypot["signals"]["suspicious_activity"]:
         if level in {"LOW", "GUARDED"}:
             level = "HIGH"
             reasons.append(
                 "Risk escalated because suspicious "
                 "honeypot activity overrides a low "
                 "aggregate score"
             )
     ```
  2. **Strong Multi-Signal Escalation (Lines 795-819):**
     ```python
     ransomware_signals = 0
     if ml["probability"] >= 0.69:
         ransomware_signals += 1
     if filesystem["score"] >= 60:
         ransomware_signals += 1
     if system["score"] >= 40:
         ransomware_signals += 1
     if honeypot["score"] >= 50:
         ransomware_signals += 1

     if ransomware_signals >= 3:
         if level != "CRITICAL":
             level = "CRITICAL"
         reasons.append(
             "Three or more independent ransomware "
             "evidence sources are active"
         )
     ```
  3. **Alert Engine Emergency Severity Escalation (`ml_model/alert_engine.py` Lines 389-408):**
     Escalates any alert to `EMERGENCY_CONTAINMENT_RECOMMENDED` and severity `CRITICAL` if `vssadmin` shadow-copy deletion or multi-layer critical indicators are confirmed.
- **(b) Self-test with ML probability 0.55 resulting in HIGH:**
  - Located in `ml_model/risk_engine.py` (Lines 1019-1052, `Scenario 3: honeypot escalation`).
  - **Four Input Scores:**
    1. **ML Score:** `55.0` (ML probability = `0.55`, below the 0.69 threshold)
    2. **Filesystem Score:** `0.41`
    3. **System Score:** `0.0`
    4. **Honeypot Score:** `91.0` (due to `suspicious_activity: True`, `events_observed: 1`)
    - **Weighted Sum Score:** $55.0 \times 0.50 + 0.41 \times 0.20 + 0.0 \times 0.15 + 91.0 \times 0.15 = \mathbf{41.23}$ (Normally `GUARDED`, as $41.23 \le 49$).
    - **Resulting Risk Level:** Escalated to **`HIGH`** because suspicious honeypot activity overrides the low aggregate score.
- **(c) Risk Score Computation for Missed Test Samples R00016 and R00017:**
  - In `ml_model/processed/layer2_prepared/test_metadata.csv`, samples R00016 and R00017 store complete Layer 2 filesystem features, but **neither Layer 6a (VSS/system telemetry) nor Layer 6b (honeypot) are stored in the offline evaluation dataset** (the offline dataset evaluates the Layer 2/3 classifier pipeline).
  - Evaluated with default/untriggered system and honeypot signals ($0.0$ scores):
    - **Sample R00016** (ML probability = `0.648`):
      - ML Score: `64.8`
      - Filesystem Score: `39.64`
      - System Score: `0.0`
      - Honeypot Score: `0.0`
      - **Weighted Risk Score:** $64.8 \times 0.50 + 39.64 \times 0.20 + 0 + 0 = \mathbf{40.33}$
      - **Risk Level:** `GUARDED` (Decision: `NO_RANSOMWARE_DECISION`)
    - **Sample R00017** (ML probability = `0.606`):
      - ML Score: `60.6`
      - Filesystem Score: `53.87`
      - System Score: `0.0`
      - Honeypot Score: `0.0`
      - **Weighted Risk Score:** $60.6 \times 0.50 + 53.87 \times 0.20 + 0 + 0 = \mathbf{41.07}$
      - **Risk Level:** `GUARDED` (Decision: `NO_RANSOMWARE_DECISION`)

### EVIDENCE
- `ml_model/risk_engine.py` (Lines 712-820, 1019-1052)
- `verification_output/run_scenario3.py`
- `verification_output/eval_missed_samples.py`

### CONFIDENCE
**Confirmed in code and verified by computation.**

### SUGGESTED PAPER WORDING
> "The Layer 4 risk decision engine augments the linear weighted formula ($R = 0.50 \cdot \text{ML} + 0.20 \cdot \text{FS} + 0.15 \cdot \text{SYS} + 0.15 \cdot \text{HP}$) with two deterministic safety overrides: (1) an active decoy interaction immediately elevates a `LOW` or `GUARDED` risk level to `HIGH` regardless of aggregate score, and (2) concurrent alerts across three or more evidence sources escalate the incident to `CRITICAL`."

---

## 9. Window Type

### ANSWER
The 30-second window in `BehavioralWindow` is **TUMBLING (non-overlapping, discrete 30-second intervals)**, NOT sliding.
- When started, `BehavioralWindow.start()` sets `self.window_start = time.time()` and resets all counters.
- Incoming Watchdog events are appended to the active window until `elapsed_seconds() >= duration_seconds` (`is_expired() == True`).
- Upon expiry, `_finalize_window()` is called in `backend/monitor.py`, extracting features, clearing the buffer, setting `self.behavioral_window = None`, and immediately opening a brand-new discrete window with `_new_window()` (`BehavioralWindow(duration_seconds=30.0)`).
- Windows do not slide continuously event-by-event; each 30-second epoch is distinct and non-overlapping.

### EVIDENCE
- `ml_model/monitoring/behavioral_window.py`:
  - **Open:** Lines 81-105 (`start()`)
  - **Fill:** Lines 111-143 (`add_event()`)
  - **Check Expiration:** Lines 207-219 (`is_expired()`)
  - **Close/Finalize:** Lines 225-275 (`finalize()`)
- `backend/monitor.py`:
  - Lines 391-397 (`_new_window()`)
  - Lines 407-427 (`_finalize_window()`)
  - Lines 640-660 (Monitoring polling loop)

### CONFIDENCE
**Confirmed in code.**

### SUGGESTED PAPER WORDING
> "Filesystem telemetry is aggregated across discrete, non-overlapping 30-second tumbling windows before feature extraction and inference."

---

## 10. Splitting and Leakage

### ANSWER
- **Split Code and Method:**
  Located in `ml_model/prepare_layer2_dataset.py` (Lines 94-170). The split is **strictly scenario-aware**:
  - Entire scenarios were assigned to either train, validation, or test.
  - The script asserts zero scenario overlap with `check_no_overlap(TRAIN_SCENARIOS, VALIDATION_SCENARIOS, TEST_SCENARIOS)`.
  - CashCat light rename was assigned to Train; CashCat heavy rename was assigned to Validation; unseen Ransomsim3 scenarios and mass extension rename were assigned to Test.
- **Exact and Near-Duplicate Analysis Across Splits:**
  - Evaluated on all 33 features across the 359 samples:
    - **Exact cross-split duplicates:**
      - Train vs Validation: **0 exact duplicates**
      - Train vs Test: **0 exact duplicates**
      - Validation vs Test: **0 exact duplicates**
    - **Within-split duplicates:** **0 duplicates** in Train, **0 duplicates** in Validation, **0 duplicates** in Test.
    - **Near-duplicate analysis in standardized feature space ($\text{StandardScaler}$ Euclidean distance):**
      - Distance $< 0.01$: **0 pairs**
      - Distance $< 0.05$: **0 pairs**
      - Distance $< 0.10$: **0 pairs**
      - Distance $< 0.20$: **0 pairs**
      - Distance $< 0.50$: **0 pairs**
      - Distance $< 1.00$: **0 pairs**
- **Conclusion:** There is **zero data leakage or feature duplication** across the training, validation, and test partitions.

### EVIDENCE
- `ml_model/prepare_layer2_dataset.py` (Lines 94-199)
- `verification_output/check_leakage.py`
- `verification_output/task10_leakage_report.json`

### CONFIDENCE
**Confirmed in code and empirical distance verification.**

### SUGGESTED PAPER WORDING
> "To prevent data leakage, dataset splitting was performed strictly by workload scenario rather than random sample shuffling. Euclidean distance analysis in standardized feature space verified zero identical or near-duplicate feature vectors across training, validation, and test partitions."

---

## 11. Conflicting Results

### ANSWER
- **Search for "97.14", "96.97", "97.30" vs "98.45":**
  - **98.45% (Test Evaluation Metric):**
    - `ml_model/processed/layer3_training/final_test_results.json`: Line 14 (`"accuracy": 0.9844961240310077`)
    - `ml_model/models/layer3_metadata.json`: Line 51 (`"accuracy": 0.9844961240310077`)
    - `backend/routes/prediction_routes.py`: Line 190 (`"model_accuracy": 98.45`)
    - `backend/monitor.py`: Line 614 (`"model_accuracy": 98.45`)
    - `backend/socket_events.py`: Line 86 (`prediction_data.get("model_accuracy", 98.45)`)
    - `frontend/src/pages/MLEngine.tsx`: Lines 138, 314, 347
    - `frontend/src/pages/Dashboard.tsx`: Line 225
  - **97.14%, 96.97%, 97.30%:**
    - These numbers appeared in `docs/GITHUB_UPLOAD_AUDIT.md` (Line 29), describing MLEngine metrics.
    - In `ml_model/models/layer3_metadata.json`, the deployed model metrics are:
      - Precision: `1.0` (100.0%)
      - Recall: `0.979797` (97.98%)
      - Specificity: `1.0` (100.0%)
      - Accuracy: `0.984496` (98.45%)
    - Where did 97.14% come from? In threshold tuning (`ransomware3 - Windows PowerShell.txt` Lines 615-620), thresholds 0.44–0.49 on validation produced accuracy 97.14%. Also, 96.97% is the rounded recall/precision recorded in `backend/model_metadata.py`.
- **Authoritative Test Result File:**
  - `ml_model/processed/layer3_training/final_test_results.json`
  - `ml_model/models/layer3_metadata.json`
- **Recomputation of Test Metrics from Saved Model and Held-Out Test Set:**
  Executed in `verification_output/recompute_test_metrics.py`:
  - **Test Samples:** 129 (30 benign, 99 ransomware)
  - **Decision Threshold:** 0.69
  - **Accuracy:** `0.9844961240310077` $\rightarrow$ **98.45%** (127/129 correct)
  - **Precision:** `1.0` $\rightarrow$ **100.00%** (97/97)
  - **Recall:** `0.9797979797979798` $\rightarrow$ **97.98%** (97/99)
  - **F1 Score:** `0.9897959183673469` $\rightarrow$ **98.98%**
  - **ROC-AUC:** `1.0000`
  - **Specificity:** `1.0` $\rightarrow$ **100.00%** (30/30)
  - **Confusion Matrix:** $\text{TN}=30, \text{FP}=0, \text{FN}=2, \text{TP}=97$.

The paper claims of **98.45% accuracy, 97.98% recall, and ROC-AUC 1.0000** are **100% REPRODUCED AND CONFIRMED**.

### EVIDENCE
- `ml_model/processed/layer3_training/final_test_results.json`
- `ml_model/models/layer3_metadata.json`
- `verification_output/recompute_test_metrics.py`
- `verification_output/new_measurement_test_evaluation.json`

### CONFIDENCE
**Confirmed in code and authoritative test results.**

### SUGGESTED PAPER WORDING
> "On the held-out 129-sample test partition evaluated at the locked operating threshold of 0.69, the model achieved 98.45% accuracy, 100.0% precision, 97.98% recall, and an ROC-AUC of 1.0000, with zero false positives (TN=30, FP=0, FN=2, TP=97)."

---

## Summary of Paper Claims NOT Supported or Contradicted

1. **MLRan Sample Count:**
   - *Claim:* "3,897 samples, 75/25 split (2,922 / 975)".
   - *Reality:* **Contradicted**. The actual dataset used contains **4,880 samples** split **80/20** (**3,905 training / 975 testing**).
2. **MLRan Decision Threshold:**
   - *Claim:* Evaluated at threshold 0.69.
   - *Reality:* **Contradicted**. The MLRan benchmark was evaluated using Scikit-Learn's standard **0.50 threshold** (`predict()`). Threshold 0.69 applies strictly to the internal Layer 3 detector.
3. **Latency and Resource Benchmarks:**
   - *Claim:* "Latency 28.6 ± 6.4 ms from window expiry to alert; feature extraction 3.18 ± 0.84 ms; inference 12.45 ms (9.82–18.60); 1,250 events/sec; CPU idle <0.2%, burst 1.8–3.4%; RAM 84.2–118.5 MB."
   - *Reality:* **NOT FOUND** in repository. No benchmark script or output file produced these specific numbers.
4. **Behavioral Windowing Type:**
   - *Claim / Assumption:* Sliding window.
   - *Reality:* **Contradicted**. The window implementation is strictly **tumbling (non-overlapping discrete 30-second epochs)**.
"""

with open("verification_output/verification_report.md", "w", encoding="utf-8") as f:
    f.write(report_text)

print("Verification report written successfully to verification_output/verification_report.md")
