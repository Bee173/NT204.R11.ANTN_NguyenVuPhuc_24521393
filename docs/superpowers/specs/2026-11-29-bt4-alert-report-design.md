# BT4: Alert và Report

## Mục tiêu và phạm vi

Hoàn thiện pipeline sau Detection Event của BT3 theo BT4.pdf. Code ngắn, hàm có
trách nhiệm rõ ràng, chỉ dùng thư viện chuẩn Python cho BT4. Không thay rule
matching, không làm dashboard hoặc tự động block traffic.

## Phương án

- JSONL: dễ xem nhưng cập nhật nhóm và truy vấn cần thêm xử lý.
- SQLite (phương án đã trình bày và được yêu cầu triển khai): có sẵn trong Python,
  lưu bền vững, cập nhật nhóm và lọc bằng SQL có tham số.

## Cấu trúc

- `src/alert/config.py`: dataclass cấu hình, đọc JSON, kiểm tra cấu hình.
- `src/alert/manager.py`: validate/normalize, severity, filter, aggregation.
- `src/alert/repository.py`: SQLite, upsert nhóm, tìm nhóm, query.
- `src/report/generator.py`: dictionary thống kê chung, text và JSON.
- `report.py`: CLI đọc repository và xuất báo cáo.
- `main.py`: chuyển Detection Event vào Alert Manager khi có `--rules`.
- `TEST/BT4/TC01_*` đến `TC14_*`: script tái hiện, kết quả kiểm thử.

## Contract

Alert giữ đầy đủ Detection Event, thêm UUID `alert_id`, `severity`,
`first_seen`, `last_seen`, `count`. `timestamp` bằng `first_seen` của nhóm.
Field bắt buộc: timestamp hữu hạn không âm; SID/rev nguyên dương; msg không
rỗng; IPv4/IPv6 hợp lệ; port 0..65535; TCP/UDP. application_protocol thiếu dùng
UNKNOWN, flow_id/priority/classtype thiếu dùng null. Không dùng raw packet.

Priority mặc định 1 -> HIGH, 2 -> MEDIUM, 3 -> LOW; priority thiếu/ngoài mapping
dùng MEDIUM (cấu hình được). Severity gồm CRITICAL/HIGH/MEDIUM/LOW.
Filter chạy trước lưu và aggregation. Kết quả process gồm status, reason, alert;
status là created/aggregated/filtered/rejected/error, không crash vì event lỗi.

Aggregation window cố định [first_seen, first_seen + window], khóa tối thiểu
SID + src_ip + dst_ip. Để tránh mất severity/protocol/classtype khi thống kê,
nhóm còn phân biệt các field này. Event tới sớm hơn first_seen tạo nhóm riêng;
không ghép ngược làm đổi mốc cửa sổ. Cập nhật last_seen=max và count+=1;
giữ metadata cùng match info của event đầu. Tìm nhóm từ SQLite để giữ đúng khi
khởi động lại; không cần cache không giới hạn.

Repository query dùng thời gian first_seen với khoảng đóng [from,to]. Report
đếm nhóm có first_seen trong khoảng; tổng count là toàn bộ count của các nhóm
được chọn, không khẳng định đó là số detection chính xác trong khoảng cắt ngang
một nhóm. total_alerts và mọi phân bố/Top-N đếm nhóm; total_events=sum(count).
Bucket theo giờ UTC dùng first_seen. Top-N hòa điểm sắp theo tên để ổn định.

CLI report chỉ mở database hiện có ở chế độ read-only; không đọc lại packet.
Output text và JSON cùng sinh từ một dictionary. Không có dữ liệu trả báo cáo
rỗng hợp lệ. from/to nhận Unix seconds hoặc ISO 8601; chuỗi thiếu timezone
được hiểu là UTC và ghi rõ trong trợ giúp.

## Cấu hình và xử lý lỗi

JSON cấu hình: storage_path, minimum_severity, suppressed_sids,
aggregation_enabled/window, severity_mapping, default_severity, report_top_n.
Path trong JSON tính từ thư mục chứa file cấu hình. CLI có thể override DB path.
Không truncate database lúc chạy main. Không cho output trùng PCAP/rule/config/DB.
SQL tham số hóa, không nội suy input vào SQL. Lỗi repository được báo rõ, không
giả vờ lưu thành công. Kiểm tra cấu hình trước khi tạo output.

## Kiểm thử và Git

TC01-TC14 theo đề; thêm boundary window, out-of-order, restart, config lỗi,
query injection, report rỗng, CLI và end-to-end PCAP. Chạy lại verifier BT1-BT3
trên bản sao tạm để giữ nguyên artifact của người dùng.

Commit riêng task và từng test; commit/push cách nhau khoảng 7-10 phút thực tế,
kiểm thử có thể kéo dài hơn. Dùng identity Ber từ commit gần nhất theo trao đổi;
giữ khai báo AI. Không stage thay đổi BT3 README và các file có sẵn của người dùng.
