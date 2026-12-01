# Review mô hình DDoS Detection & Mitigation + Kế hoạch cải thiện Recall

_Ngày review: 2026-12-01 · Trạng thái: chưa sửa code, mới review + lập kế hoạch_

## 0. Kết luận nhanh

Recall thấp (**6/11 = 54.5%**, theo metadata `models/randomforest_model.joblib`: TN=223, FP=0, FN=5, TP=6) **không phải do thuật toán**, mà do **dữ liệu bị gán nhãn sai**:

- 44 mẫu nhãn `1` thì **26 mẫu (59%) có `packet_count_per_second < 50`**, phần lớn bằng **0** → thực tế cổng đó không gửi gì nhưng vẫn bị gán "attack".
- Nguyên nhân gốc: `scripts/gen_dataset.py` cho 2 attacker cùng chạy `iperf3 -c 10.0.0.1`, nhưng **`iperf3 -s` chỉ phục vụ 1 client/lần** → attacker thứ hai bị từ chối ("server is busy") và không phát traffic, nhưng collector vẫn gắn nhãn 1 cho cổng của nó.
  Ví dụ trong dữ liệu: mỗi vòng có 2 attacker (s6:1 + s6:2, s6:2 + s1:3, …) thì đúng 1 cổng có ~2.700–4.500 pps, cổng còn lại ~0 pps.
- Với nhãn như vậy, mô hình (Precision = 1.0) đang hành xử **đúng**: nó không thể nhận "0 pps" là tấn công. Trần recall lý thuyết ≈ 41–60%.

→ **Sửa pipeline sinh dữ liệu/gán nhãn trước, rồi mới tune model.**

---

## 1. Các điểm cần sửa theo file

### 1.1 `scripts/gen_dataset.py` (nghiêm trọng nhất)
| # | Vấn đề | Sửa |
|---|---|---|
| G1 | Nhiều client `iperf3` cùng đánh vào **một** server `iperf3 -s` trên h1 (cả pha attack 2 attacker và pha benign 3 client) → chỉ 1 client chạy thật. | Mở nhiều server trên các port khác nhau: `iperf3 -s -p 520{i} -D`, mỗi client dùng `-p` riêng. Hoặc dùng công cụ flood không cần server: `hping3 --flood --udp -d 1400 10.0.0.1`, `hping3 -S --flood -p 80` (SYN flood), `hping3 --icmp --flood`. |
| G2 | Chỉ có **một kiểu tấn công** (UDP iperf 30–80 Mbps, gói 1400B) → model học "pps lớn = attack", tấn công nhẹ/khác kiểu sẽ bị bỏ lọt. | Đa dạng hóa: UDP flood, TCP SYN flood, ICMP flood, gói nhỏ (64B) và lớn, tốc độ từ thấp (2–10 Mbps, "low-rate") đến cao; nhiều attacker (1–4) và attacker ở nhiều switch khác nhau. |
| G3 | Traffic benign quá đơn giản và cũng bị lỗi G1. | Thêm HTTP (wget/curl tới webserver), iperf TCP tốc độ cao hợp lệ (bulk transfer) để model không nhầm "lưu lượng cao = attack" → tránh FP khi tăng recall. |
| G4 | Pha attack chỉ 35s, poll 10s → mỗi vòng chỉ ~3 mẫu/attacker. 44 mẫu dương là quá ít. | Tăng số vòng (≥ 30) và thời gian attack (60–90s); mục tiêu ≥ 500 mẫu dương. |
| G5 | Nhãn được đặt **trước** khi lệnh tấn công khởi động, và các lệnh chạy nền `&` có thể thất bại im lặng. | Đặt state `attack` **sau** khi xác nhận process chạy (kiểm tra `pgrep`/output), ghi log stderr thay vì `>/dev/null`. |

### 1.2 `integration/collect_dataset.py`
| # | Vấn đề | Sửa |
|---|---|---|
| C1 | Gán nhãn chỉ dựa vào "cổng nằm trong danh sách attacker" → không kiểm chứng traffic thật. | Thêm bộ lọc sanity: nếu `mode=attack`, cổng là attacker nhưng `pps < ngưỡng nhỏ` (vd 50) → gán `label=-1`/bỏ, ghi log cảnh báo. |
| C2 | Cửa sổ poll vắt qua thời điểm chuyển pha (benign→skip→attack) → mẫu lẫn. | Ghi thêm `phase_id` và `phase_start` vào `label_state.json`; bỏ mẫu mà cửa sổ `[t-elapsed, t]` không nằm trọn trong một pha. |
| C3 | `elapsed` lần đầu = `interval` giả định. | Đã bỏ mẫu first-sighting – OK; giữ nguyên. |
| C4 | Không lưu cột `round/phase_id` → không thể split theo nhóm thời gian (xem M3). | Thêm cột `round`. |

### 1.3 `ml_service/features.py`
| # | Vấn đề | Sửa |
|---|---|---|
| F1 | Rows bảng `vlan` không có IP/L4 → `tp_src, tp_dst, ip_proto, icmp_code, icmp_type` **luôn = 0** trong toàn bộ dataset (5/8 feature vô dụng). | Bỏ khỏi `NUMERIC_FEATURE_COLUMNS`, hoặc lấy proto từ bảng `vlan_acl`/thêm ACL đếm theo proto. |
| F2 | `avg_packet_size` lên tới **32.834 B** (> MTU) với nhãn 0 ở s2:2 → delta packet/byte lệch nhau do Prometheus scrape packet & byte ở 2 thời điểm khác nhau. | Clip `avg_packet_size` về [0, 1514] (hoặc 9000 nếu jumbo); query packet và byte trong **cùng một** request/timestamp (`time=` cố định). |
| F3 | Chỉ có feature tức thời của 1 cửa sổ → khó phát hiện tấn công đang tăng dần. | Thêm feature thời gian/ngữ cảnh: `pps_delta` (so với poll trước), EWMA pps, `pps / median_pps_switch`, tỉ lệ cổng này trên tổng ingress switch, số cổng đang active trên switch, `pps` của ACL counter tới victim. |
| F4 | Poll 10s → độ trễ phát hiện cao, mẫu ít. | Giảm `stats_poll_interval` xuống 2–5s (cần cấu hình `interval` của Gauge tương ứng trong `gauge_config/gauge.yaml`). |

### 1.4 `ml_service/config.py`
| # | Vấn đề | Sửa |
|---|---|---|
| K1 | `NUMERIC_FEATURE_COLUMNS` chứa 5 feature hằng 0 (F1). | Cập nhật danh sách theo F1/F3. |
| K2 | `MODEL_PARAMS` không có `class_weight` trong khi dữ liệu mất cân bằng **95:5** (892 vs 44). | `RandomForest/DecisionTree/LogisticRegression/SVM`: `class_weight="balanced"` (hoặc `balanced_subsample` cho RF). |
| K3 | `FEATURE_COLUMNS` (có `flow_duration_nsec`, `flags`…) là code chết, gây nhầm; `train.py` còn import nó. | Xóa, hoặc đổi tên rõ ràng là legacy. |
| K4 | `ddos_threshold_percent = 20` tính trên **toàn bộ cổng của switch**: switch 3 host, 1 attacker = 33% → vượt; nhưng nếu switch có nhiều cổng hơn, 1 attacker sẽ bị bỏ qua. | Đổi logic sang theo từng cổng (xem B1). |

### 1.5 `ml_service/model.py`
| # | Vấn đề | Sửa |
|---|---|---|
| M1 | Chọn/đánh giá theo **accuracy** – vô nghĩa khi 95% là lớp 0 (model đoán toàn 0 vẫn 95%). | Ghi và tối ưu theo **recall, F1, PR-AUC** của lớp 1. |
| M2 | Dùng ngưỡng mặc định 0.5 của `predict()`. | Thêm `decision_threshold` (lưu trong model file): chọn ngưỡng trên validation sao cho recall ≥ 0.95 với precision ≥ 0.9; `predict()` dùng `proba[:,1] >= threshold`. |
| M3 | `train_test_split` ngẫu nhiên trên dữ liệu chuỗi thời gian → các poll liên tiếp của cùng một vòng tấn công rơi vào cả train & test → metric lạc quan, không phản ánh tấn công mới. | Dùng `GroupShuffleSplit`/`GroupKFold` theo `round`, hoặc split theo thời gian. |
| M4 | Test set chỉ có 11 mẫu dương → recall dao động ±10% chỉ vì 1 mẫu. | Dùng `StratifiedGroupKFold` 5-fold, báo cáo mean ± std. |
| M5 | `confidence = max(proba)` → không phải xác suất DDoS. | Trả `proba[:,1]` làm `ddos_score`. |
| M6 | `dataset_hash = hash(df.to_json())` – `hash()` của Python bị salt theo process → hash không ổn định. | Dùng `hashlib.sha256`. |
| M7 | Model `.joblib` được train bằng sklearn **1.9.1** nhưng môi trường local là 1.3.2 → `InconsistentVersionWarning`, có thể sai kết quả. | Pin version trong `requirements.txt`/`ml_service/requirements.txt`, lưu `sklearn.__version__` vào metadata và kiểm tra khi load. |
| M8 | Không có `fillna` / lọc nhãn không hợp lệ (`label=-1` từ C1). | Lọc `label in {0,1}` trước khi train. |

### 1.6 `ml_service/train.py`
| # | Vấn đề | Sửa |
|---|---|---|
| T1 | `best_model` chọn theo accuracy. | Chọn theo F1/recall lớp 1 (hoặc PR-AUC). |
| T2 | `evaluate_model` tự split lại với cách khác → có thể đánh giá trên dữ liệu đã train. | Lưu chỉ số test (hoặc dùng holdout file riêng `data/holdout.csv`). |
| T3 | `set_current(best)` chỉ đặt trong bộ nhớ, không lưu → bridge vẫn dùng `default_model`. | Ghi `models/active_model.json` và bridge đọc file này. |
| T4 | Không có tune hyper-params. | Thêm `--tune` dùng `RandomizedSearchCV(scoring="recall"/"f1", cv=StratifiedGroupKFold)`. |

### 1.7 `integration/faucet_ml_bridge.py`
| # | Vấn đề | Sửa |
|---|---|---|
| B1 | Mitigation chỉ khi `% cổng bị đoán DDoS > 20%` của switch, và chỉ chặn **1** cổng (`max(source_ports)`) mỗi lần. Khi có 2 attacker trên cùng switch, cổng thứ 2 bị bỏ qua; cooldown 300s theo `victim_port` còn chặn luôn lần thứ 2. | Quyết định **theo từng cổng**: chặn mọi cổng có `ddos_score ≥ threshold` trong K/N poll liên tiếp (vd 2/3) – vừa tăng recall hệ thống vừa giảm FP. Cooldown theo `(switch, source_port)`. |
| B2 | `source_ports[in_port] += flow.packet_count` dùng **counter tích lũy** chứ không phải rate → cổng lâu đời luôn thắng. | Dùng `packet_count_per_second` của row tương ứng. |
| B3 | Không làm mượt theo thời gian → một poll ramp-up (vd 780 pps) có thể bị bỏ qua. | Giữ lịch sử score per-port (deque), dùng EWMA. |
| B4 | `_find_victim_port` hardcode map IP→port của Mininet, fallback "s1 → port 1" khi lỗi. | Chỉ dùng cho demo; ghi rõ cấu hình hoặc lấy từ `faucet.yaml`. |
| B5 | `_schedule_unblock` mất khi bridge restart → cổng bị chặn vĩnh viễn. | Lưu danh sách block (kèm thời hạn) vào file; khi khởi động thì dọn các block hết hạn. |
| B6 | `fcntl` import → không chạy trên Windows (chỉ ảnh hưởng chạy local). | Ghi chú chỉ chạy Linux/container. |

### 1.8 `data/FlowStatsfile.csv`, `models/`
- Dataset hiện tại: 936 dòng, 44 nhãn 1 (26 nhãn sai) → **cần thu thập lại** sau khi sửa G1–G5, C1–C2. Giữ bản cũ thành `data/FlowStatsfile_v1.csv` để so sánh.
- `models_test/`, `random_forest_confusion_matrix.png`, `test_fixes.sh`, `train_model.sh` (trùng `scripts/train_model.sh`, `deploy/train_model.sh`) → dọn trùng lặp.

---

## 2. Kế hoạch cải thiện (theo thứ tự ưu tiên)

### Giai đoạn 1 – Xác nhận chẩn đoán (0.5 ngày)
1. Chạy lại đánh giá trên dataset hiện tại sau khi **loại các mẫu nhãn 1 có pps < 50**. Kỳ vọng recall nhảy lên ~95–100% → chứng minh vấn đề là nhãn.
2. Trên VM: `h1 iperf3 -s`, chạy 2 client đồng thời, xác nhận client thứ 2 báo "server is busy".
- **Done khi:** có số recall trước/sau lọc ghi vào file này.

**Kết quả (2026-12-01)** – script `scripts/check_label_noise.py` (RF, cùng tham số, cùng split `random_state=42`):

| Kịch bản | n | Nhãn 1 | Holdout (TN/FP/FN/TP) | Recall holdout | 5-fold recall | 5-fold F1 |
|---|---|---|---|---|---|---|
| A. Baseline (dữ liệu gốc) | 936 | 44 | 223/0/5/6 | **0.545** | 0.475 ± 0.12 | 0.635 |
| B. Bỏ nhãn 1 có pps < 10 | 911 | 19 | 223/0/1/4 | 0.800 | 0.933 ± 0.13 | 0.960 |
| B. Bỏ nhãn 1 có pps < 50 | 910 | 18 | 223/0/0/5 | **1.000** | 0.950 ± 0.10 | 0.971 |
| C. Đổi nhãn 1 có pps < 50 → 0 | 936 | 18 | 230/0/0/4 | 1.000 | 1.000 ± 0.00 | 1.000 |

Kết luận:
- Baseline tái hiện **đúng** metadata của model đã lưu (recall 0.545) → chẩn đoán được xác nhận: recall thấp là do **nhiễu nhãn**, không phải do thuật toán. Precision luôn = 1.0.
- Mẫu bị bỏ sót duy nhất ở ngưỡng 10 là cổng s1:3 ở pha khởi động tấn công (19.6 pps) → cần feature theo thời gian (F3) và logic K-of-N (B3) để bắt giai đoạn ramp-up.
- ⚠️ Sau khi lọc chỉ còn **18 mẫu dương** → con số 100% **không đáng tin** để kết luận model đã tốt; nó chỉ chứng minh rằng dữ liệu sạch thì tách được. Bắt buộc làm Giai đoạn 2 (thu thập lại).
- Chưa làm: bước 2 (kiểm chứng `iperf3` "server is busy" trên VM Mininet) – cần chạy thủ công trên Ubuntu VM.

### Giai đoạn 2 – Sửa sinh dữ liệu & gán nhãn (1–2 ngày)
1. G1: mỗi attacker/benign client có server port riêng hoặc dùng `hping3`.
2. G2/G3: thêm đa dạng kiểu tấn công + benign tải cao.
3. G5, C1, C2, C4: xác thực nhãn, thêm `round`/`phase_id`, bỏ mẫu cửa sổ chồng pha.
4. F2: query packet/byte cùng timestamp, clip `avg_packet_size`.
5. Thu thập ≥ 30 vòng → mục tiêu ≥ 500 mẫu dương, tỉ lệ dương 15–30%.
- **Done khi:** không còn mẫu nhãn 1 với pps≈0; phân phối pps 2 lớp được vẽ và kiểm tra.

**Đã sửa code (2026-12-01)** – chưa chạy trên VM Mininet:

| Mục | File | Thay đổi |
|---|---|---|
| G1 | `scripts/gen_dataset.py` | 20 server `iperf3` (port 5201–5220) trên mỗi victim, mỗi client 1 port riêng; khởi động lại server trước mỗi pha (server có thể bị kẹt "busy"). `pkill` chỉ gọi 1 lần vì các host Mininet dùng chung PID namespace. |
| G2 | `scripts/gen_dataset.py` | 5 kiểu tấn công: `udp_flood`, `udp_small` (64B), `udp_lowrate` (5–12 Mbps), `syn_flood`, `icmp_flood` (hping3; nếu thiếu hping3 thì dùng UDP thay thế); 1–4 attacker; victim ở 5 subnet (h1 có trọng số cao hơn). |
| G3 | `scripts/gen_dataset.py` | Benign: TCP bulk 5–20 Mbps, TCP nhẹ, HTTP (`wget` → `http.server`), ping; **có cả benign chạy nền trong pha tấn công** → có mẫu âm "khó". |
| G4 | `scripts/gen_dataset.py` | Mặc định 30 vòng, mỗi pha 60s (tham số `--attack-sec`, `--benign-sec`, `--seed`). |
| G5 | `scripts/gen_dataset.py` | Chỉ ghi state `attack` **sau khi** kiểm tra process attacker còn chạy sau 3s; attacker chết sớm bị loại khỏi nhãn, log ở `/tmp/gen_dataset/`. State ghi atomic, có `round`, `phase_id`, `phase_start`, `attack_type`. |
| — | `scripts/gen_dataset.py` | Client chỉ gửi tới victim **cùng subnet** (README: routing liên VLAN không hoạt động). |
| C1 | `integration/collect_dataset.py` | Cổng attacker có pps < `--min-attack-pps` (mặc định 50) → bỏ, không gán nhãn 1. |
| C2 | `integration/collect_dataset.py` | Chỉ ghi mẫu khi cả cửa sổ đo nằm trọn trong 1 pha (cùng `phase_id`, `phase_start` ≤ đầu cửa sổ); bỏ mẫu stale / first-seen. |
| C4 | `integration/collect_dataset.py` | Thêm cột `interval_sec, round, phase_id, mode, attack_type`; từ chối ghi nối vào file có header cũ; mặc định `--out FlowStatsfile_v2.csv`, `--interval 5`. |
| F2 | `ml_service/faucet_client.py` | 1 range query `[30s]` cho cả packet & byte → cùng 1 lần scrape + timestamp mẫu thật; bỏ cặp counter lệch scrape. |
| F2 | `ml_service/features.py` | Rate tính theo timestamp mẫu Gauge; mẫu stale giữ rate cũ (không còn rơi về 0 giả); clip `avg_packet_size` ≤ 1518. |
| — | `docker/Dockerfile.mininet`, `deploy/install_ubuntu.sh` | Cài thêm `hping3`, `wget`. |

Đã kiểm tra offline: compile OK; unit test logic tính rate (timestamp, stale, clip) và logic gán nhãn (attacker im lặng, ranh giới pha, mẫu stale) đều pass.
**Còn lại (cần VM):** build lại image mininet, chạy collector + generator, xác nhận log không có "server is busy", rồi chạy `scripts/check_label_noise.py data/FlowStatsfile.csv` và vẽ phân phối pps theo `attack_type`.

**Ghi nhận khi chạy thật (2026-12-01):**
- Lượt thu thập thực tế ghi vào `data/FlowStatsfile.csv` (không phải `_v2`) để khớp `config.ini`/`DATASET_PATH`.
- Lỗi: vòng lặp HTTP benign thoát ngay (shell ngoài đã thay `$end` thành chuỗi rỗng) → đã sửa trong code (`timeout … sh -c '…'`), lượt đang chạy vẫn dùng code cũ. Không ảnh hưởng nhãn, chỉ thiếu traffic HTTP.
- Tấn công iperf3 UDP nhiều máy: máy đầu làm nghẽn link victim, các máy sau treo ở bước bắt tay TCP nên process vẫn sống nhưng không gửi gì → C1 loại đúng. Lần sau: chuyển các kiểu `udp_*` sang `hping3 --udp` (không cần bắt tay).
- Dự đoán kết quả (RF, tham số hiện tại): recall 0.85–0.93, precision 0.90–0.97, F1 0.88–0.95 khi chia ngẫu nhiên; thấp hơn vài % khi chia theo `round`. Ca khó: `udp_lowrate`, `syn/icmp_flood` ở mức `u1000`.

### Kết quả dataset v2 (2026-12-02) – `scripts/evaluate_dataset.py`

Dataset: 11.396 dòng, 615 nhãn 1 (5,4%), 30 vòng, 30/30 pha tấn công chạy thật (`attackers_failed: 0`), **0 mẫu nhãn 1 có pps < 50** → nhãn sạch. 5 feature L4 vẫn hằng số (F1 chưa sửa).

| Cách đánh giá (RF, tham số hiện tại) | Accuracy | Precision | Recall | F1 | FP | FN |
|---|---|---|---|---|---|---|
| v1 (dữ liệu cũ, chia ngẫu nhiên) | 0.979 | 1.000 | 0.545 | 0.706 | 0 | 5 |
| A. v2, chia ngẫu nhiên (như `train.py`) | 0.994 | 0.920 | **0.974** | 0.946 | 13 | 4 |
| B. v2, chia theo `round` (5-fold) | 0.988 | 0.890 | **0.878** | 0.884 | 67 | 75 |
| C. B + `class_weight=balanced_subsample` | 0.986 | 0.863 | 0.889 | 0.876 | 87 | 68 |
| C + ngưỡng 0.2 | – | 0.802 | 0.937 | 0.864 | 142 | – |

Recall theo kiểu tấn công (B): `udp_lowrate` 1.00 · `udp_flood` 0.99 · `icmp_flood` 0.90 · `udp_small` 0.87 · **`syn_flood` 0.56**.

**Phát hiện quan trọng:**
1. **62/67 FP là cổng của chính victim** trong `icmp_flood`/`syn_flood`: victim tự trả echo-reply / SYN-ACK cho mỗi gói tấn công → lưu lượng *vào switch* từ cổng victim giống hệt cổng attacker. Nhãn 0 là **đúng**, nhưng feature chỉ đo ingress theo cổng **không thể** phân biệt. Nguy hiểm khi mitigation: bridge có thể **chặn chính victim**.
2. **`syn_flood` bị bỏ sót** vì hping3 trong VM chỉ đạt ~85–1.480 pps (median 461), thấp hơn thiết kế (1k–10k pps) và trùng vùng benign (p99.9 = 484 pps).
3. Hạ ngưỡng/`class_weight` không giúp: đổi recall lấy FP (FP lại chủ yếu ở cổng victim) → vấn đề nằm ở **feature**, không phải ở cân bằng lớp.
4. Dự đoán trước đó: A và B nằm trong khoảng dự đoán; `udp_lowrate` dễ hơn dự đoán (gói 554B rất khác TCP bulk 1.5KB).

### Model đã train lại (commit `0ed713b`, 2026-12-01 18:30, trên VM, sklearn 1.9.1)

`models/randomforest_model.joblib` train trên 11.396 mẫu v2, tập test 25% (2.849 mẫu) – tái hiện được trên Windows, trùng khớp từng ô:

| | Đoán 0 | Đoán 1 |
|---|---|---|
| Thật 0 | 2682 | 13 |
| Thật 1 | 4 | 150 |

Accuracy 0.9940 · Precision 0.9202 · **Recall 0.9740** · F1 0.9464 (chia ngẫu nhiên). Chia theo `round`: Recall 0.878 · Precision 0.890 · F1 0.884.

`plot_confusion_matrix.py` đã sửa `test_size` 0.2 → 0.25 cho khớp `train.py` (bản 0.2 lấy ~3/4 tập test từ dữ liệu đã train).

⚠️ 5 model còn lại trong `models/` (DecisionTree, KNN, LogisticRegression, NaiveBayes, SVM) **vẫn train trên dữ liệu v1** (936 mẫu, 2026-11-24, recall 0.45–0.55); `models_test/` là model cũ hơn nữa (2026-11-14). Bridge dùng RandomForest nên không ảnh hưởng, nhưng `/models` và `/models/{type}/activate` sẽ trả về model cũ → train lại `--all` hoặc xóa.

### Giai đoạn 3 – Feature & huấn luyện (1–2 ngày)

**Ưu tiên mới (từ kết quả v2):**
- **F5 – feature theo đích:** thêm `port_is_top_dst` (host của cổng là IP nhận nhiều traffic nhất, theo ACL counter `vlan_acl`) và/hoặc `rx_tx_ratio` từ port stats (`of_port_rx/tx_packets`). Cần thu thập lại (collector phải ghi các cột này + cột `victim`).
- **B7 – rào an toàn trong bridge (làm ngay, không cần model mới):** không bao giờ chặn cổng mà host của nó là victim IP đang bị tấn công.
- **G6 – sinh dữ liệu:** đo pps thật của hping3 và chỉnh `-i` / dùng `--flood` có giới hạn; chuyển `udp_*` sang `hping3 --udp` (tránh máy tấn công iperf3 bị treo ở bước bắt tay).
- **C5 – collector:** ghi cột `victim` để biết cổng victim khi phân tích.
1. K1/F1: bỏ 5 feature hằng 0; F3: thêm feature ngữ cảnh/thời gian.
2. K2: `class_weight="balanced"`.
3. M3/M4: `StratifiedGroupKFold` theo `round`.
4. M1/T1: metric chính = recall & F1 lớp 1, PR-AUC; M2: tune ngưỡng quyết định.
5. T4: `RandomizedSearchCV` cho RF (`n_estimators`, `max_depth`, `min_samples_leaf`, `max_features`); thử thêm `HistGradientBoostingClassifier`.
6. M7: pin version sklearn.
- **Mục tiêu:** Recall ≥ 0.95, Precision ≥ 0.90 (CV mean), không có fold recall < 0.85.

### Giai đoạn 4 – Logic phát hiện/giảm thiểu (1 ngày)
1. B1/B2/B3: quyết định per-port, dùng rate, K-of-N + EWMA; chặn tất cả cổng tấn công.
2. B5: lưu trạng thái block bền vững.
3. F4: giảm poll interval xuống 5s (đồng bộ Gauge).
- **Done khi:** kịch bản 2–3 attacker trên 2 switch đều bị chặn trong ≤ 2 poll.

### Giai đoạn 5 – Đánh giá end-to-end (0.5–1 ngày)
1. Tạo holdout set từ phiên thu thập **riêng** (kiểu tấn công khác, vd SYN flood tốc độ thấp) – không dùng để train.
2. Đo: recall/precision per-sample, **detection rate per-attack-event**, thời gian phát hiện (TTD), số cổng benign bị chặn nhầm.
3. Cập nhật `README.md` + bảng kết quả trong file này.

## 3. Bảng theo dõi
| Giai đoạn | Trạng thái | Kết quả |
|---|---|---|
| 1. Xác nhận chẩn đoán | ✅ Phần offline xong (còn kiểm chứng iperf3 trên VM) | Baseline 0.545 → 1.000 holdout / 0.95 CV sau khi bỏ nhãn sai |
| 2. Sửa dữ liệu | ✅ Xong (commit `6160e92`) | 11.396 dòng, 615 nhãn 1 (5,4%), 30 vòng, 0 nhãn 1 có pps < 50. Recall 0.545 → 0.878 (chia theo round) / 0.974 (chia ngẫu nhiên) |
| 3a. Train lại RF trên v2 | ✅ Xong (`0ed713b`) | Recall 0.974 / F1 0.946 (ngẫu nhiên); 0.878 / 0.884 (theo round). 5 model khác còn cũ |
| 3. Feature & train | ⏳ Tiếp theo | Ưu tiên: B7 (không chặn victim), F5 (feature theo đích), F1, M3 (chia theo round) |
| 4. Logic bridge | ⏳ | |
| 5. Đánh giá E2E | ⏳ | |
