# Bằng chứng cho bản sửa FGCS-D-26-02703

**Kết luận cho tác giả:** có thể sửa các số đo D6/D8 của *prototype GKR* mà không đổi kiến trúc bài. Không dùng các số dưới đây để tuyên bố đã chạy P128, đã chứng minh an toàn 128 bit cho bridge, hoặc đã xác thực giao dịch trên chuỗi. Đây là bằng chứng cho bản sửa sau vòng phản biện thứ nhất, không phải quyết định của tạp chí.

## R1.4 — đo lại bằng verifier thực

Cùng binary release, fixture `basic`, seed 42, CPU logic 11. Mỗi cặp chạy D6 và D8, đổi thứ tự ở cặp chẵn; mỗi điểm là một tiến trình mới. Cả 20 lần đều kiểm hash của statement và được `GKRVerifier::verify_with_output_values` chấp nhận với **mọi residual bằng 0**. Đây là 10 lần lặp cùng một input ở mỗi độ sâu, không phải 10 mẫu từ các mạng khác nhau.

| Độ sâu | Gate | Sinh GKR, ms | Kiểm hash statement, ms | Public GKR verify, ms | RSS đỉnh tiến trình, KiB | Bundle nhị phân, byte |
|---|---:|---:|---:|---:|---:|---:|
| D6 | 4.831.678 | 963,17 | 565,27 | 867,82 | 339.406 | 392.317 |
| D8 | 5.977.150 | 1.452,16 | 712,23 | 1.066,38 | 444.138 | 406.285 |

Thời gian và RSS là trung vị. Hai phép kiểm được bấm giờ riêng; verifier GKR cũng tự ràng buộc statement. Không cộng các trung vị để suy ra độ trễ đầu cuối. Số byte là bincode của bundle GKR, không gồm assignment công khai, FRI, folding, chữ ký hay calldata. [CSV từng lần](gkr/fips202/samples.csv), [min/max, SD mẫu, giới hạn tài nguyên, hash binary và lịch chạy](gkr/fips202/summary.json), [D6](gkr/fips202/r01-d6/depth6-basic/metrics.json), [D8](gkr/fips202/r01-d8/depth8-basic/metrics.json). Mỗi độ sâu có một bundle mẫu; cả 10 bundle của độ sâu đó có cùng digest. Số block suy từ độ dài fixture là 1 cho message và 6/8 cho node MPT; không phải bộ đếm permutation theo thời gian chạy.

Phiên bản trước hết bộ nhớ khi chạy D6. Sau khi bỏ việc tạo chỉ mục không được đọc và tránh sao chép circuit trong runner, D6 và D8 chạy tới phép kiểm residual và **đều bị từ chối**; xem [D6](gkr/memfix/d6-first/depth6-basic/failure.json) và [D8](gkr/memfix/d8-first/depth8-basic/failure.json). Nguyên nhân của residual sai ở hai fixture này là bảng Iota của Keccak-f[1600]: 15/24 phần tử khác dãy sinh theo FIPS 202. Bản sửa chỉ thay các giá trị bảng, không đổi điều kiện chấp nhận. [Kiểm tra release](checks.txt) gồm vector hoán vị XKCP, digest Ethereum và residual D6/D8. Circuit sửa có statement hash riêng; không gắn số mới vào circuit hay proof lịch sử.

## Các ý phản biện khác

| Mục | Có bằng chứng | Giới hạn khi viết bài |
|---|---|---|
| R1.1, P2.4 | [TLC](formal/tlc/summary.json): 401, 110 và 54 trạng thái phân biệt; ba hàng đợi tìm kiếm đều hết; có witness cho 26 trường hợp. Model kiểm tính duy nhất theo từng cặp replay key và chính sách tại bước thực thi. | Model hữu hạn, không phải kiểm định gateway. Finality dựa vào checkpoint bên ngoài. Policy/committee/epoch phải do verifier chọn; sự trùng khớp giữa proof, chữ ký và replay store chưa được chứng minh trên một đường triển khai. |
| R1.2, R1.5 | Kiểm hai giá trị cuối GKR trên **input tường minh**. Sweep FRI độc lập xác nhận byte và query; xem đợt `20261204T165635Z-fri-q-sweep`. | Chưa có chứng minh hai opening trên cùng codeword đã cam kết, knowledge của giao thức ghép, chi phí extractor hay hằng số QROM cụ thể. P128 vẫn là profile phân tích. Không thêm PCS mới để đổi câu trả lời cho reviewer. |
| R1.3 | [Mô hình S3](estimator/run.json) tái tạo ba hàng theo giả định của bài. | Không chạy được Sage 10.10 trên máy này. Không có kết quả thực thi lattice-estimator, cận norm được verifier P128 thực thi, hay kết luận về độ khó Module-SIS từ ba hàng này. |
| R1.6 | Dòng lịch sử được truy về đúng CSV. Hai workload Group B dùng Nightstream trên quan hệ zero khác nhau; một workload từng mang nhãn Symphony. | Không phải hai backend cùng chứng minh quan hệ bridge. Lần thử phân giải dependency Nightstream offline dừng ở `p3-challenger 0.5.1`. Không có chuỗi comparator mới hay bằng chứng nhanh hơn Symphony/SuperNeo. |
| R1.7, P1.5 | [10 cặp nhân vành d=4096](ring/summary.json): hai kernel trả cùng kết quả; trung vị của tỷ số thời gian theo cặp là 109,48. | Chỉ là phép nhân vành; không phải mức tăng tốc của prover hay bridge. Keccacheck và wrapper 45 KiB vẫn không có phép đo tương ứng. |
| R1.7, P0.4/P1.4 | [Loopback](admission/run/summary.json): 4/4 ở 2 request/s và 8/8 ở 4 request/s được cấp slot và verifier trả `valid`; [đối soát](admission/receipt-check.json) bằng digest của response và ID do worker phát. | Cùng một proof số học nhỏ, debug build có instrumentation, tối đa một request đang xử lý. Không suy ra tải bão hòa, tốc độ bridge, hay có giao dịch đã thực thi. Execution không quan sát được, không ghi là 0. |
| R1.7, P1.3 | [Batch](batch/attempts.json): driver hiện có đã thử B=1 ở D6 và D8. Cả hai dừng khi yêu cầu cấp 1.610.612.736 byte, dưới giới hạn không gian địa chỉ 1.644.593.152 byte cho **toàn** tiến trình. | Không có batch đã verify; B=4/16/64 không chạy sau điểm dừng. Không điền thời gian, byte/transfer, hay gas từ một mô hình vào ô đo thực. |

## Tái lập và phạm vi biên tập

`sha256sum -c SHA256SUMS` kiểm bản lưu này. [Provenance](provenance.json) và [source overlay](gkr/fips202/runner-source.patch) xác định đúng source trên Git parent `95b53d7a9c051181e0ec727734405d391781c74c`. Trong **checkout riêng** của parent đó, áp overlay bằng `git apply`, dùng nightly của repo và dependency đã cache. Build `cargo build --release --locked --offline -p evm-relation-bench --bin bridge_relation_full`. Chạy `target/release/bridge_relation_full --depths 6 --seed 42 --out <thư-mục-mới>`; lặp lại với depth 8 và thư mục khác. Dùng một CPU và `RAYON_NUM_THREADS=1` để đối chiếu timing; so hash proof, số gate và giá trị verify trước khi so thời gian. Đây là đối chiếu cục bộ, chưa phải tái lập độc lập trên máy thứ hai.

Thư mục `output/benchmark-evidence/20261204T173502Z-fgcs-closure/` giữ đủ mẫu, stderr, source của model/test, command chạy TLC và hướng dẫn Sage. Đề xuất biên tập: giữ kiến trúc, tách hàng lịch sử khỏi hàng mới, ghi verifier và encoding bên cạnh số liệu, trình bày giả định chưa kiểm là giả định. Chưa sửa bản thảo, hình hay thư phản hồi; chưa công bố hoặc nộp lại.
