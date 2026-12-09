# Đối chiếu cho bản sửa LatticeBridge

**Khuyến nghị:** giữ kiến trúc và hai profile như hiện tại; báo số đo của prototype ở đúng công đoạn. Không dùng các phép đo thành phần để khẳng định P128 đã được triển khai hoặc đạt 128 bit. [Đợt đo D6/D8](../20261204T173502Z-fgcs-closure/README.md) vẫn giữ nguyên; dưới đây là các kiểm tra bổ sung, không phải lượt chạy lại bộ benchmark đó.

| Vấn đề | Kết quả có thể dùng | Điều không suy ra |
|---|---|---|
| R1.4: nhãn thời gian | **“GKR proof generation after circuit evaluation”**: trung vị 963,17 ms ở D6 và 1.452,16 ms ở D8. Hai hash ở bước đánh giá circuit và tạo bundle đều **nằm ngoài** timer sinh proof. `measure_bridge_gkr` bấm giờ riêng cho bước kiểm binding và public GKR verify. | Không phải latency đầu cuối. Không sửa nhãn bảng lịch sử ở `95b53d7` thành nhãn của thí nghiệm này. |
| R1.1/R1.5: hai opening | Cùng vector công khai đã pad cho mỗi depth, cả bốn claim `v_u,v_v` bằng MLE tính lại và bằng hệ số giữa của một tích đa thức. [Phép kiểm và cận bậc cho đúng hai fixture](captures/20261205-fgcs-revision-checks/openings/summary.json). | Digest tính sau thí nghiệm không phải commitment có trước challenge. Không suy ra opening có xác thực, knowledge extractor hay cận DEEP cho P128. |
| R1.2: định lý QROM | [Bản đầy đủ ePrint 2025/2166](https://eprint.iacr.org/2025/2166), Thm. 6.10, 8.3, 11.3, cho các thành phần của một phép biến đổi BCS cụ thể. Hệ số 80 chỉ thuộc bước state restoration. [Điều kiện và đối chiếu với CMS19](captures/20261205-fgcs-revision-checks/qrom/README.md). | Không phải `C` của bridge. Chưa có ánh xạ SHAKE256 vào mô hình oracle, knowledge của giao thức ghép, extractor có chi phí cụ thể, hay thế `K=2^20` đã chứng minh. |
| R1.3: folding và lift | Trong vành đã chọn, các đơn thức có dấu có hiệu đôi một khả nghịch nhưng chỉ có 8.192 lựa chọn (13 bit). Mọi tập có hiệu đôi một khả nghịch chiếu đơn ánh vào từng slot: số phần tử nhỏ hơn `2^64`. Biên 4 chữ số của biểu thức scalar cũng được kiểm bằng số nguyên chính xác. [Lập luận, điều kiện và phản ví dụ cho suy luận về norm](captures/20261205-fgcs-revision-checks/analysis/README.md). | Khả nghịch không bảo đảm nghịch đảo có norm nhỏ. Không chọn challenge mới cho triển khai; chưa có bản lift toàn verifier, cận extractor hay số đo Sage. |
| R1.4/R1.7: Keccak | Với preimage account 82 byte của seed 42, gadget thực phát 344.256 gate, 170 layer, một permutation; hai input biên 136/137 byte đều cần hai permutation. Cả 24 lần đánh giá, gồm 6 warm-up, khớp toàn bộ 256 bit digest. [CSV theo thứ tự chạy](captures/20261205-fgcs-revision-checks/keccak/samples.csv) · [thống kê](captures/20261205-fgcs-revision-checks/keccak/summary.json). | Đây là gadget bitsliced hiện có. Không phải Keccacheck, số R1CS, số đo sinh proof, hay hệ số tăng tốc. |
| R1.1/R1.7: policy và chi phí | V1 có tail 104 byte; bảng 282 byte của bài là một encoding **khác**. Nếu descriptor do verifier ghim và nhận dạng không mơ hồ, chi phí truyền thêm cho descriptor có thể bằng 0, nhưng không vì vậy mà miễn phí cập nhật. Nếu truyền digest 64 byte một lần cho batch cùng policy, phần tăng là `64/B` byte/transfer. [Các trường hợp, kể cả B vượt domain](captures/20261205-fgcs-revision-checks/analysis/result.json). | Không phải proof và ba chữ ký đã buộc cùng policy. Không có calldata hay chuyển tiền thực. Giá dữ liệu tính từ số byte zero/nonzero cũng không phải gas thực thi. |
| P0.8: đọc lại proof từ gói | `verify_saved_gkr` dựng lại statement từ fixture công khai và kiểm proof đã lưu **không chạy prover**. D6 và D8 được chấp nhận; ghép proof D8 với fixture D6 bị từ chối ở statement hash. [Kết quả process riêng](captures/20261205-fgcs-revision-checks/replay/result.json). | Cùng máy và cùng họ implementation; chưa có tái lập bởi một nhóm độc lập hoặc trên máy thứ hai. |

**Không đổi trạng thái do thiếu dữ liệu.** Batch prototype B=1 đã thất bại ở D6 và D8 dưới giới hạn RAM; không có timing cho B=4/16/64. Hai workload Group B lịch sử khác statement và không cho phép so sánh nhanh/chậm giữa các hệ thống. Bài hiện hành không khẳng định có wrapper 45 KiB: không cần xây một wrapper mới để trả lời reviewer. Chứng minh finality/ủy quyền/replay trên gateway thật và import một backend mới không thuộc phép kiểm này.

## Tái lập từ gói implementation

`captures/` chỉ chứa nguồn và dữ liệu công khai đã chọn. `SHA256SUMS.captures` dùng đường dẫn tính từ `captures/`. Trong một **checkout riêng** dựng từ Git parent và source overlay như mô tả ở [hướng dẫn gói](../../../README.md#local-fgcs-source-packets), đặt các bản ghi về đúng tên ban đầu (không ghi đè dữ liệu khác):

```sh
A=docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks
D=output/benchmark-evidence/20261205-fgcs-revision-checks
(cd "$A/captures" && sha256sum -c ../SHA256SUMS.captures) || exit 1
mkdir -p output/benchmark-evidence && cp -an "$A/captures/." output/benchmark-evidence/
python3 -B "$D/analysis/check.py" | cmp - "$D/analysis/result.json"
python3 -IB "$D/openings/check.py" | cmp - "$D/openings/summary.json"
python3 -B "$D/keccak/summarize.py" "$D/keccak" | cmp - "$D/keccak/summary.json"
```

Dùng Python 3.12+ cho ba lệnh đối chiếu. Lệnh `cargo run ... --example verify_saved_gkr` cho hai fixture nằm ở [hướng dẫn gói](../../../README.md#local-fgcs-source-packets). Cốt lõi cần khớp là statement, digest, kích thước và verdict; không yêu cầu máy khác cho cùng số mili giây. `keccak/replay.sh` là công thức của **máy đo ban đầu** với rlib và CPU đã ghim; không phải cam kết binary tái lập từng byte ở nền tảng khác. Tài liệu phản biện riêng, thư và PDF không thuộc bộ số liệu này. Chưa phát hành hoặc nộp lại.
