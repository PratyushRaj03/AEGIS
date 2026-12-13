# AEGIS – ML Generalization Investigation Report (Phase 3.5)

**Datasets Investigated:**
- **Dataset A (Morning Bot):** `Friday-WorkingHours-Morning.pcap_ISCX.csv` (`191,033` rows: `189,067 BENIGN`, `1,966 Bot` = `1.03%` attack; `8` source IPs, `8` destination IPs for `Bot`; `64.1%` targeting `dst_port=8080`).
- **Dataset B (Afternoon DDoS):** `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`225,745` rows: `97,718 BENIGN`, `128,027 DDoS` = `56.71%` attack; `2` source IPs, `2` destination IPs for `DDoS`; `99.998%` targeting `dst_port=80`).

**Strict Anti-Leakage Protocol:**
All preprocessors (`SimpleImputer`, `RobustScaler`, `OneHotEncoder`) were fit strictly on source `X_train`, supervised binary thresholds were selected exclusively on source `X_val`, unsupervised `IsolationForest` cutoffs were anchored at the 95th percentile of `BENIGN` source `X_val` anomaly scores, and all external evaluation captures remained completely unseen during training and threshold selection. Failed/zero-recall models are preserved in full below.

---

## 1. Root Causes of Cross-Dataset Generalization Failure

1. **Port-Identifier Shortcut Dominance (`37.0%` & `20.2%` Tree Importance):**
   `aegis.flow.v1` included raw `src_port` and `dst_port` integers. Morning `baseline_rf_24f` placed `0.2661` importance on `dst_port` and `0.1041` on `src_port` (`0.3702` combined, learning `dst_port=8080 => Bot`); Afternoon `baseline_rf_24f` placed `0.1559` on `dst_port` and `0.0461` on `src_port` (`0.2020` combined, learning `dst_port=80 => DDoS`). Ablating `src_port`/`dst_port` caused Morning in-domain Macro F1 to drop from `0.9965` to `0.7031`, proving that nearly 30 Macro-F1 points relied on port memorization rather than flow dynamics.
2. **Disjoint Single-Attack Training Boundaries:**
   Afternoon `DDoS` consists of large TCP volumetric responses (`Total Length of Bwd Packets` median `11,601 B`, `Max Packet Length` median `5,755 B`, `Packet Length Mean` median `833.5 B`), whereas Morning `Bot` consists of small C2 packets (`Total Length of Fwd Packets` median `6 B`, `Total Length of Bwd Packets` median `18 B`, `Packet Length Mean` median `6.0 B`). A binary supervised tree trained on `{BENIGN, Bot}` never learns decision boundaries for high-volume `DDoS` bursts (max external `P(ATTACK) = 0.2209` across all `128,027` DDoS rows vs saved threshold `0.425`), and vice versa (max `P(ATTACK) = 0.1187` across `1,966` Bot rows vs threshold `0.375`).
3. **Severe Class-Prior & Covariate Shift:**
   Attack prevalence shifts by `+55.68` percentage points (`1.03%` vs `56.71%`), protocol balance shifts from `50.09% UDP / 49.83% TCP` to `85.41% TCP / 14.56% UDP`, and Kolmogorov-Smirnov (`KS`) distance exceeds `0.40` across `iat_std` (`0.427`), `iat_max` (`0.4228`), `pkt_size_std` (`0.4215`, `Z=3.9676`), `total_packets` (`0.4164`), `pkt_size_max` (`0.413`), `duration_sec` (`0.4108`), `fwd_packets` (`0.4097`), and `pkt_size_mean` (`0.4082`).
4. **In-Domain Split Optimism:**
   Multi-strategy split audits confirmed that standard stratified splits leak repeating host endpoint pairs across splits (`7,919` overlapping groups in Morning, `3,088` in Afternoon). In Morning chronological evaluation (`time_ordered`), `attack_recall` dropped from `0.9924` (`stratified`) / `0.9863` (`group_stratified`) to **`0.0000`** (`f1_macro = 0.4975`), and Afternoon `group_stratified` fell back to `stratified` because only 2 attacker IPs generated all 128,027 DDoS rows.

---

## 2. Multi-Strategy Validation Audit

| Dataset | Requested Strategy | Applied Strategy | Endpoint Group Overlap | Test Attacks | Accuracy | Macro F1 | Attack Recall | ROC-AUC | PR-AUC |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Morning (`Bot`) | `stratified` | `stratified` | 7,919 | 393 | 0.9998 | 0.9961 | 0.9924 | 0.9987 | 0.9974 |
| Morning (`Bot`) | `group_stratified` | `group_stratified` | 0 | 292 | 0.9999 | 0.9965 | 0.9863 | 0.9964 | 0.9886 |
| Morning (`Bot`) | `time_ordered` | `time_ordered` | 1,521 | 371 | 0.9902 | 0.4975 | **0.0000** | 0.9866 | 0.4216 |
| Afternoon (`DDoS`) | `stratified` | `stratified` | 3,088 | 25,606 | 0.9999 | 0.9999 | 0.9998 | 1.0000 | 1.0000 |
| Afternoon (`DDoS`) | `group_stratified` | `stratified` *(fallback)* | 3,088 | 25,606 | 0.9999 | 0.9999 | 0.9998 | 1.0000 | 1.0000 |
| Afternoon (`DDoS`) | `time_ordered` | `time_ordered` | 584 | 11,425 | 0.9970 | 0.9961 | 0.9984 | 1.0000 | 1.0000 |

---

## 3. Baseline vs. Candidate Improvement Comparison

### Direction A: Friday Morning (`Bot`) $\rightarrow$ Unseen Friday Afternoon (`DDoS`, `225,745` flows)

| Model Candidate | Features / Scaler | Val Thresh | In-Domain F1-M | Ext Acc | Ext Attack Recall | Ext FNR | Ext Benign FPR | Ext Macro F1 | Ext PR-AUC | Ext ROC-AUC | External Confusion Matrix `[[TN, FP], [FN, TP]]` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `baseline_rf_24f` *(Baseline)* | `all_24` / `none` | 0.425 | 0.9965 | 0.4320 | **0.0000** | 1.0000 | 0.0020 | 0.3017 | 0.6227 | 0.6054 | `[[97527, 191], [128027, 0]]` |
| `port_agnostic_rf_d12` | `port_agnostic_22` / `none` | 0.400 | 0.7031 | 0.4224 | 0.0017 | 0.9983 | 0.0263 | 0.2984 | 0.6508 | 0.6256 | `[[95147, 2571], [127812, 215]]` |
| `port_agnostic_rf_reg_d6` | `port_agnostic_22` / `robust` | 0.575 | 0.6912 | 0.4172 | 0.0013 | 0.9987 | 0.0379 | 0.2954 | 0.6968 | 0.7016 | `[[94010, 3708], [127859, 168]]` |
| `port_agnostic_et_d8` | `port_agnostic_22` / `robust` | 0.750 | 0.8536 | 0.4556 | **0.0456** | 0.9544 | 0.0072 | **0.3495** | **0.7764** | 0.7563 | `[[97018, 700], [122195, 5832]]` |
| `port_agnostic_hgb_d6` | `port_agnostic_22` / `none` | 0.850 | 0.6582 | 0.4207 | 0.0002 | 0.9998 | 0.0282 | 0.2963 | 0.6667 | 0.6730 | `[[94962, 2756], [128007, 20]]` |
| `iforest_benign_port_agn` | `port_agnostic_22` / `robust` | -0.0495 | 0.4811 | 0.4600 | **0.1833** | 0.8167 | 0.1774 | **0.4234** | 0.6995 | **0.7603** | `[[80379, 17339], [104559, 23468]]` |

### Direction B: Friday Afternoon (`DDoS`) $\rightarrow$ Unseen Friday Morning (`Bot`, `191,033` flows)

| Model Candidate | Features / Scaler | Val Thresh | In-Domain F1-M | Ext Acc | Ext Attack Recall | Ext FNR | Ext Benign FPR | Ext Macro F1 | Ext PR-AUC | Ext ROC-AUC | External Confusion Matrix `[[TN, FP], [FN, TP]]` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `baseline_rf_24f` *(Baseline)* | `all_24` / `none` | 0.375 | 0.9999 | 0.9895 | **0.0000** | 1.0000 | 0.0002 | 0.4974 | **0.0395** | 0.7309 | `[[189020, 47], [1966, 0]]` |
| `port_agnostic_rf_d12` | `port_agnostic_22` / `none` | 0.300 | 0.9995 | 0.9889 | 0.0000 | 1.0000 | 0.0008 | 0.4972 | 0.0271 | 0.7016 | `[[188917, 150], [1966, 0]]` |
| `port_agnostic_rf_reg_d6` | `port_agnostic_22` / `robust` | 0.425 | 0.9990 | 0.9894 | 0.0000 | 1.0000 | 0.0003 | 0.4973 | 0.0320 | **0.8237** | `[[189001, 66], [1966, 0]]` |
| `port_agnostic_et_d8` | `port_agnostic_22` / `robust` | 0.500 | 0.9731 | 0.9851 | **0.0178** | 0.9822 | 0.0049 | **0.5082** | 0.0280 | 0.7860 | `[[188144, 923], [1931, 35]]` |
| `port_agnostic_hgb_d6` | `port_agnostic_22` / `none` | 0.550 | 0.9991 | 0.9891 | 0.0000 | 1.0000 | 0.0007 | 0.4973 | 0.0218 | 0.6041 | `[[188944, 123], [1966, 0]]` |
| `iforest_benign_port_agn` | `port_agnostic_22` / `robust` | -0.0420 | 0.3931 | 0.9300 | **0.0224** | 0.9776 | 0.0606 | 0.4851 | 0.0077 | 0.3310 | `[[177611, 11456], [1922, 44]]` |

---

## 4. Feature Importance Comparison

- **Baseline Morning RF (`port_importance_share = 0.3702`):** `dst_port` (`0.2661`), `src_port` (`0.1041`), `pkt_size_mean` (`0.0960`)
- **Port-Agnostic Morning Reg-RF (`port_importance_share = 0.0`):** `pkt_size_mean` (`0.1680`), `bwd_bytes` (`0.1276`), `iat_min` (`0.0892`)
- **Port-Agnostic Morning ExtraTrees (`port_importance_share = 0.0`):** `protocol_UDP` (`0.3344`), `protocol_TCP` (`0.2379`), `duration_sec` (`0.0809`)
- **Baseline Afternoon RF (`port_importance_share = 0.2020`):** `fwd_bytes` (`0.2218`), `dst_port` (`0.1559`), `fwd_packets` (`0.1419`)
- **Port-Agnostic Afternoon Reg-RF (`port_importance_share = 0.0`):** `fwd_bytes` (`0.2327`), `fwd_packets` (`0.1268`), `bwd_bytes` (`0.0994`)
- **Port-Agnostic Afternoon ExtraTrees (`port_importance_share = 0.0`):** `protocol_UDP` (`0.1662`), `pkt_size_std` (`0.1271`), `pkt_size_mean` (`0.1213`)

---

## 5. Honest Conclusion & Known Limitations

- **Did attack recall improve on genuinely external data?** Only marginally among leakage-free models:
  - In **Direction A (`Morning -> Afternoon DDoS`)**, `port_agnostic_et_d8` raised external attack recall from `0.0000` to `0.0456` (Macro F1 `0.3495`, ROC-AUC `0.7563`, PR-AUC `0.7764` at `0.0072` FPR), while `BENIGN`-only `IsolationForest` reached `0.1833` recall (`23,468` TP, Macro F1 `0.4234`, ROC-AUC `0.7603`) at `0.1774` `BENIGN` FPR due to normal-baseline shift.
  - In **Direction B (`Afternoon DDoS -> Morning Bot`)**, ranking ROC-AUC improved from `0.7309` to `0.8237` (`port_agnostic_rf_reg_d6`), yet attack recall remained `0.0000`–`0.0224` across all tested classifiers and `IsolationForest`, because low-volume `Bot` flows sit inside Afternoon `BENIGN` traffic distributions (`IsolationForest` ROC-AUC `0.3310`).
- **Defensible Engineering Finding:** No single-attack supervised classifier in the 24-feature or 22-feature schema generalizes reliably to a completely unseen attack family under leakage-free evaluation. Broad threat coverage requires multi-attack-family training corpora (with separate held-out attack captures) paired with complementary anomaly ensembles calibrated per deployment baseline.
