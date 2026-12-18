# Cross-Domain Intrusion Detection with XGBoost and Few IoT Labels
## Project Summary for Professor Presentation

*Main E4 results (section 5.2) come from the 10-seed Colab runs of 2026-12-18 (seeds 42–51; E4 `20261218T022451Z_E4_fcc38071`, shallow-baseline E8 `20261218T044949Z_E8_dd34e599`). They were analysed with `scripts/analyze_predictions.py` following the analysis plan locked on 2026-12-16 (`docs/ANALYSIS_PLAN.md`): paired by seed, Wilcoxon with Holm correction, and bootstrap 95% intervals. Context and E5–E7 numbers come from the earlier 3-seed runs and are descriptive only.*

---

## 1. Research question

With only a handful of labeled IoT flows (K benign + K attack), does adding labeled enterprise traffic (CIC-IDS2017 / CIC-IDS2018) help XGBoost detect attacks on IoT traffic (CICIoT2023)? And if it helps, is the gain in **ranking** (separating benign from attack) or only in the **operating point** (where the decision threshold lands)?

- Source and target use different feature extractors (CICFlowMeter vs. the CICIoT2023 extractor); only **7 candidate feature pairs** are mapped by name.
- The IoT DEV set is **97.65% attack**; benign traffic is the minority.

---

## 2. The seven mapped features (`config/feature_mapping.json`)

| Canonical name | CIC-IDS2017 | CIC-IDS2018 | CICIoT2023 |
|---|---|---|---|
| `flow_packets_per_second` | `Flow_Packets/s` | `Flow Pkts/s` | `Rate` |
| `forward_packets_per_second` | `Fwd_Packets/s` | `Fwd Pkts/s` | `Srate` |
| `backward_packets_per_second` | `Bwd_Packets/s` | `Bwd Pkts/s` | `Drate` |
| `packet_length_min` | `Min_Packet_Length` | `Pkt Len Min` | `Min` |
| `packet_length_mean` | `Packet_Length_Mean` | `Pkt Len Mean` | `AVG` |
| `packet_length_max` | `Max_Packet_Length` | `Pkt Len Max` | `Max` |
| `packet_length_std` | `Packet_Length_Std` | `Pkt Len Std` | `Std` |

**Audit finding: the mapping is semantically weak.**
- IoT packet lengths are full frame sizes (minimum 42 B for UDP, 54 B for TCP); CIC lengths are payload only (median 0 B in 2018). The four length features differ by a header offset.
- `Drate` is 0 in every IoT row checked; `Rate` and `Srate` have identical quantiles. In practice the target sees about 5 distinct features.
- Other candidates (`Number`, `Weight`, `IAT`, `Header_Length`, `flow_duration`) are constant, artefactual or defined differently in CICIoT2023, so they were not added.

This explains the zero-shot failure in E3 (below).

---

## 3. Protocol

- **IoT DEV split per seed:** stratified 60% adaptation pool / 40% holdout. All methods, sources and budgets of a seed share the same holdout.
- **Label budget:** K benign + K attack from the pool (K = 10, 50, 200), nested across K. `source_only` uses no IoT labels.
- **Threshold:** fixed at 0.5 in the main configs; never tuned on holdout labels.
- **Cost:** FP = 100, FN = 1. This ratio is an assumption of the study, not a measured operational cost.
- **SUPPLEMENTARY set** (`ciciot2023_supplementary_test.csv`): never read by E0–E6/E8. Used once by E7 after locking the configuration with code/data hashes. It was examined in a previous project, so E7 is **supplementary evidence, not an independent holdout**.
- **Provenance:** every run is an immutable snapshot with SHA-256 of inputs, code, config, CSVs and predictions; `results/current/<stage>.csv` can be rolled back.
- **Known limitation:** splits are by row, not by device/session/time; flows of one attack session can appear in both pool and holdout.

---

## 4. Stages (E0–E8)

| Stage | Purpose |
|---|---|
| E0 | Data audit: mapped features and label prevalence |
| E1 | In-domain baselines (2017, 2018, IoT DEV) with LR, RF, XGBoost |
| E2 | Related-domain transfer 2017 → 2018 and 2018 → 2017 |
| E3 | Zero-shot 2017 → IoT and 2018 → IoT |
| **E4** | **Main study:** K labels per class; `source_only`, `target_only`, `pooled`, `weighted`, `weighted_adaptive`, `self_training`, `weighted_calibrated` |
| E5 | Sensitivity to the IoT weight α in `weighted` (2018, K = 50) |
| E6 | Measurement-drift stress test: rate/length features × (1 ± ε) (not an adversarial attack) |
| E7 | One locked evaluation on IoT SUPPLEMENTARY (legacy methods only) |
| E8 | Ablations: feature engineering, adaptive weighting, self-training, shallower XGBoost; optional DANN hybrid |

Methods:
- `weighted`: class balance within each domain, then the IoT labels receive a fixed share α = 0.5 of the total weight.
- `weighted_adaptive`: also reweights source rows by a target-budget uncertainty heuristic (or a logistic domain-discriminator density ratio in E8).
- `self_training`: adds confident pseudo-labels from the unlabeled adaptation pool (not from the holdout).
- `weighted_calibrated`: reserves ⌈0.3·K⌉ labels per class for sigmoid calibration.

---

## 5. Results

### 5.1 Context (E1–E3, XGBoost, mean of 3 seeds)

| Scenario | Macro-F1 | AUROC | Reading |
|---|---:|---:|---|
| E1 in-domain 2017 / 2018 / IoT | 0.999 / 0.882 / 0.964 | 1.000 / 0.986 / 1.000 | Each domain is learnable with its own labels |
| E2 2017 → 2018 / 2018 → 2017 | 0.188 / 0.478 | 0.693 / 0.551 | Even related CIC datasets transfer poorly |
| E3 2017 → IoT / 2018 → IoT | 0.026 / 0.363 | 0.623 / **0.258** | Zero-shot fails; 2018 → IoT ranking is *inverted* |

### 5.2 Main study E4: 10 seeds (expected cost per 1,000 flows at 97.65% attack prevalence, FP:FN = 100:1)

"Oracle" is the cost at the best threshold chosen *with holdout labels*. It measures ranking quality and is a diagnostic only, never a result any method can achieve. The best constant policy (flag everything) costs 976.5.

Two `target_only` baselines are compared, as pre-registered: the default XGBoost (depth 6, 500 trees) and a shallow one (depth 3, 200 trees, `reg_lambda` 5).

| Source | K | Method | AUROC | FPR @0.5 | Cost @0.5 | Cost @oracle |
|---|---:|---|---:|---:|---:|---:|
| – | 10 | `target_only` default | 0.941 | 15.4% | 468.8 | 181.7 |
| – | 10 | `target_only` shallow | 0.942 | 13.6% | 428.6 | 177.4 |
| 2018 | 10 | `weighted` | 0.964 | 1.8% | 210.5 | 185.1 |
| 2017 | 10 | `weighted` | 0.941 | 0.4% | 295.6 | 232.0 |
| – | 50 | `target_only` default | 0.970 | 2.4% | 140.7 | 117.0 |
| – | 50 | `target_only` shallow | 0.974 | 1.7% | 134.1 | 116.8 |
| 2018 | 50 | `weighted` | 0.982 | 1.0% | 119.0 | 110.6 |
| 2017 | 50 | `weighted` | 0.981 | 0.5% | 143.5 | 122.3 |
| – | 200 | `target_only` default | 0.988 | 2.0% | 92.0 | 73.2 |
| – | 200 | `target_only` shallow | 0.988 | 1.5% | 82.8 | 72.6 |
| 2018 | 200 | `weighted` | 0.989 | 1.1% | 74.4 | 68.7 |
| 2017 | 200 | `weighted` | 0.989 | 1.0% | 83.2 | 78.0 |

Paired difference `weighted` − `target_only` in cost @0.5 (mean, bootstrap 95% interval, seeds where `weighted` is cheaper, Holm-corrected p):

| Source, K | vs. default baseline | vs. shallow baseline |
|---|---|---|
| 2018, K = 10 | −258 [−451; −72], 8/10, p = 0.20 | −218 [−397; −46], 8/10, p = 0.39 |
| 2018, K = 50 | −22 [−38; −8], 8/10, p = 0.07 | −15 [−27; −0.3], 8/10, p = 0.39 |
| 2018, K = 200 | −18 [−26; −9], 8/10, p = 0.06 | −8 [−17; 0.3], 6/10, p = 0.77 |
| 2017, K = 10 | −173 [−330; −26], 6/10, p = 0.48 | −133 [−284; 3], 6/10, p = 0.83 |
| 2017, K = 50 | +3 [−17; 21], 4/10, p = 0.85 | +9 [−5; 24], 3/10, p = 0.83 |
| 2017, K = 200 | −9 [−19; 0.4], 7/10, p = 0.48 | +0.3 [−11; 12], 6/10, p = 0.85 |

**Findings, read with the pre-registered rules**

1. **No significant cost reduction from source data.** No cell is significant after Holm correction against either baseline. With source 2018 the trend favours `weighted` (8/10 seeds; the bootstrap intervals exclude 0 against the default baseline). Tuning the baseline shrinks the advantage, for example from −18 to −8 at K = 200. Under the locked rules this is reported as a trend, not as "source data reduces cost".
2. **No ranking gain in the operating region.** Oracle cost and FNR at 1% FPR show no significant difference in any cell. AUROC is slightly higher with source 2018 (+0.002 to +0.022, significant against the default baseline), but this does not carry over to low-FPR operation. One exception: with source 2018 at K = 200 there is a small gain in the very-low-FPR region (FNR at 0.1% FPR −0.06, p = 0.02 against the default baseline). With source 2017 at K = 10 ranking tends to get *worse* (oracle cost +50 to +55, interval excludes 0, not significant after Holm), a sign of negative transfer.
3. **The differences sit in the operating point.** For source 2018 at K = 10, the −258 cost difference splits into −262 from the operating gap and +3 from ranking (oracle). The operating-gap reduction is significant at K = 200 for both sources (p = 0.01 and 0.02). Regularising `target_only` acts the same way: the shallow baseline lowers the gap (−36 at K = 10) while its oracle cost barely moves (−4).
4. **The sign of the "benefit" depends on the deployment assumptions (strongest result).** At K = 10, `weighted` is significantly cheaper than the shallow baseline whenever false positives dominate (for example −1,170 per 1,000 flows with source 2017 at 10% prevalence and FP:FN = 10:1). It is significantly *more expensive* when misses dominate: at 97.65% prevalence and FP:FN = 1:1 it costs +174 (2017, 0/10 seeds better) and +58 (2018, 1/10). Oracle differences stay small across the grid. Source data makes the classifier more conservative (fewer alerts); it does not make it more discriminative.
5. **Robustness.** Seeds 45–51, never inspected before the plan was locked, point the same way; with 7 seeds no cell is significant.

**Secondary comparisons (10 seeds, against the default baseline)**
- `pooled` (no domain balancing) is significantly worse in cost and in oracle cost in most cells: genuine negative transfer.
- `weighted_calibrated` is worse on average, since it trains on fewer labels.
- `self_training` and `weighted_adaptive` track `weighted` closely, with no consistent gain.

**Earlier 3-seed E8 ablations (descriptive):** engineered features gave mixed results, better for source 2017 at K = 10 (2 seeds available) and worse or equal elsewhere.

**Data checks:** all 380 E4 and 120 E8 runs are complete and match their manifest hashes; config, code and inputs match the committed versions. The E8 run was executed twice on Colab with identical predictions, which confirms the pipeline is deterministic.

### 5.3 E5 – E7

- **E5 (2018, K = 50):** cost decreases as the IoT share α grows (16,117 → 13,833 total cost for α = 0.10 → 0.75). Source data helps less as it gets more weight.
- **E6 (2018, K = 50):** `weighted` is more fragile to measurement drift than `target_only`. Macro-F1 falls 0.648 → 0.184 for +20% drift, versus 0.671 → 0.457.
- **E7 (SUPPLEMENTARY, one run, seed 42, 2018, `weighted`, K = 50):** Macro-F1 0.647, AUROC 0.981, FPR 0.9%, FNR 9.1%. This is a single seed on a non-independent set, so it is supplementary only.

---

## 6. Contribution (as currently supported)

1. **A reproducible few-label cross-domain IDS protocol**: nested label budgets, shared holdouts, cost-based reporting, hashed snapshots and a locked one-shot evaluation.
2. **An audit of name-based feature mapping** between CICFlowMeter and CICIoT2023: payload vs. frame length, dead and duplicate features. This explains zero-shot failure.
3. **A decomposition of transfer gain into ranking and operating point**, tested on 10 seeds against a tuned baseline with a pre-registered plan. The apparent benefit of enterprise data at a fixed threshold is an operating-point effect: there is no significant ranking gain in the operating region, the cost differences come from the operating gap, and the sign of the benefit flips with the assumed prevalence and FP:FN costs.

Not claimed: a new adaptation algorithm, or that source data significantly reduces cost. The adaptation methods used are standard and none improved consistently on `weighted`.

---

## 7. Future work

- A threshold policy that uses only the label budget: estimate the IoT attack prevalence from unlabeled flows, then set the Bayes threshold for the chosen costs. The results above suggest this, rather than source data, is where the remaining cost can be recovered. If added now it would be exploratory, not pre-registered.
- XGBoost fine-tuning (source model, then further boosting on IoT labels) as another transfer baseline.
- More label budgets (K = 5, 20, 100) to locate where source data stops mattering.
- Re-extract all datasets from PCAP with one extractor so features are truly equivalent, and split by device and time.

---

## 8. How to run

```powershell
python -m pip install -e ".[test]"
python -m pytest -q

python scripts/E0_data_audit.py --data-dir data/processed
python scripts/E4_fewshot.py --data-dir data/processed            # likewise E1–E6, E8
python -m ids_xgb.pipeline list                                    # run registry

# Post-hoc analysis of saved predictions (no training)
python scripts/analyze_predictions.py --run <E4-run-dir> --label E4 --run <E8-shallow-run-dir> --label E8s `
    --baseline E4:target_only --baseline E8s:target_only --out results/analysis/<name>
# add --seeds 45 46 47 48 49 50 51 for the sensitivity analysis on seeds never inspected before

# E7 only after locking the configuration
python -m ids_xgb.pipeline lock-final --config config/E7_final_evaluation_locked.json --data-dir data/processed --reason "..."
python scripts/E7_final.py --config config/E7_final_evaluation_locked.json --data-dir data/processed
```

---

## 9. Key files

- `config/feature_mapping.json`: the 7 candidate mappings
- `src/ids_xgb/pipeline.py`: stage orchestration, hashing, registry, E7 lock
- `src/ids_xgb/fewshot.py`: split and nested label budgets
- `src/ids_xgb/improvements.py`: shared E4/E8 runner
- `src/ids_xgb/analysis.py`: ranking vs. operating-point analysis
- `docs/ANALYSIS_PLAN.md`: pre-registered analysis plan

*Updated 2026-12-18.*
