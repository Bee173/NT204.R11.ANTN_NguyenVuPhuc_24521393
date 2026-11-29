# IDS — Packet Pipeline, Core Engine, Alert và Report

Chương trình thu thập packet từ network interface hoặc file PCAP, phân tích giao thức, giải mã dữ liệu, chuẩn hóa event, theo dõi flow hai chiều và đánh giá Snort rule để sinh Detection Event.

`main.py` chạy pipeline BT1–BT2 và tùy chọn nối trực tiếp Core Engine của BT3 khi có `--rules`.
Khi bật Core Engine, BT4 xử lý Detection Event thành Alert và lưu SQLite.
`report.py` đọc các alert đã lưu để xuất báo cáo text và JSON.

## 1. Luồng xử lý

Packet Capture → Parser → Decoder → Preprocessor → Flow Tracker → Core Engine → Detection Event/JSONL

| Thành phần | Chức năng |
|---|---|
| Packet Capture | Thu thập packet trực tiếp hoặc đọc từ PCAP |
| Parser | Phân tích IPv4, TCP, UDP, HTTP, DNS và SMTP |
| Decoder | Giải mã URL, HTTP form, HTML entity và SMTP/MIME |
| Preprocessor | Kiểm tra field, chuẩn hóa dữ liệu và xác định chính sách xử lý |
| Flow Tracker | Gom packet hai chiều, theo dõi trạng thái, thống kê và timeout |
| Core Engine | Nạp Snort rule, chọn candidate, so khớp event/flow và sinh Detection Event |
| Logger | Ghi event và flow theo định dạng JSON Lines |

## 2. Cấu trúc project

```text
NT204.R11.ANTN/
├── main.py
├── src/
│   ├── capture.py
│   ├── pipeline.py
│   ├── normalized.py
│   ├── decoder.py
│   ├── preprocessor.py
│   ├── flow_tracker.py
│   ├── logger.py
│   ├── core_engine/
│   │   ├── rule_loader.py
│   │   ├── rule_parser.py
│   │   ├── rule_validator.py
│   │   ├── rule_repository.py
│   │   ├── matching_engine.py
│   │   ├── evaluation_engine.py
│   │   ├── detection_event.py
│   │   └── core_engine.py
│   └── parsers/
│       ├── network.py
│       ├── transport.py
│       ├── application_detector.py
│       └── application/
│           ├── http.py
│           ├── dns.py
│           └── smtp.py
├── TEST/
│   ├── BT1/
│   ├── BT2/
│   └── BT3/
├── output/
└── README.md
```

`TEST/BT1`, `TEST/BT2` và `TEST/BT3` chứa dữ liệu, runner, kết quả và script xác minh cho từng bài tập.

## 3. Cài đặt

Yêu cầu Python 3.10 trở lên và Scapy:

```bash
python -m pip install scapy
```

Chạy các lệnh dưới đây tại thư mục gốc project, nơi chứa `main.py`.

## 4. Cách sử dụng

### Đọc file PCAP

```bash
python main.py \
  --pcap TEST/BT2/T09_TCP_handshake/tcp_handshake.pcap \
  --output output/events.jsonl \
  --flow-output output/flows.jsonl
```

### Bắt packet trực tiếp trên macOS

```bash
sudo "$(which python)" main.py \
  --interface en0 \
  --count 20 \
  --output output/events.jsonl \
  --flow-output output/flows.jsonl
```

Thay `en0` bằng interface thực tế của máy.
`--count 0` cho phép bắt liên tục; nhấn `Ctrl + C` để dừng.

### Cấu hình xử lý

```bash
python main.py \
  --pcap TEST/BT2/T10_UDP_bidirectional/udp_dns.pcap \
  --tcp-timeout 120 \
  --udp-timeout 30 \
  --max-decode-bytes 1048576 \
  --max-form-fields 1000 \
  --output output/events.jsonl \
  --flow-output output/flows.jsonl
```

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `--interface` | Không có | Interface để bắt packet trực tiếp |
| `--pcap` | Không có | File PCAP đầu vào |
| `--output` | `output/events.jsonl` | File event |
| `--flow-output` | `output/flows.jsonl` | File flow được xuất |
| `--count` | `0` | Giới hạn packet khi bắt trực tiếp |
| `--tcp-timeout` | `120` giây | Idle timeout của TCP |
| `--udp-timeout` | `30` giây | Idle timeout của UDP |
| `--max-decode-bytes` | `1048576` byte | Giới hạn payload đưa vào Decoder |
| `--max-form-fields` | `1000` | Giới hạn số field HTTP form |
| `--allow-invalid` | Không bật | Cho phép event invalid tiếp tục; Tracker vẫn kiểm tra dữ liệu |
| `--allow-unsupported` | Không bật | Cho phép protocol chưa hỗ trợ tiếp tục; Tracker chỉ theo dõi TCP/UDP |
| `--rules` | Không có | Một hoặc nhiều file Snort rule; có giá trị thì bật Core Engine |
| `--detection-output` | `output/detections.jsonl` | File Detection Event khi Core Engine được bật |

Chọn một trong hai nguồn `--interface` hoặc `--pcap`.
File event và file flow phải khác nhau.

Mỗi lần chạy, các file JSONL output được làm trống trước khi ghi kết quả mới.
Database alert của BT4 được giữ lại giữa các lần chạy.

### Chạy end-to-end với Core Engine

```bash
python main.py \
  --pcap TEST/BT2/T01_HTTP_URL_decode/http_url_decode.pcap \
  --rules TEST/BT3/Main_integration/input.rules \
  --output output/events.jsonl \
  --flow-output output/flows.jsonl \
  --detection-output output/detections.jsonl
```

Rule match được in với tiền tố `[ALERT]` và ghi đầy đủ vào `detections.jsonl`.

### Đánh giá event bằng Core Engine

```python
from src.core_engine.core_engine import CoreEngine

engine = CoreEngine.from_rule_files(["rules/local.rules"])
detections = engine.process_event(normalized_event)
```

Có thể truyền `disabled_files` để bỏ qua file rule hoặc `disabled_sids` để vô hiệu hóa rule theo SID. `CoreEngine` tự dùng `flow_context` do Flow Tracker gắn vào event và lấy application data đã parse/decode; vẫn có thể truyền hai giá trị này trực tiếp khi cần kiểm thử. Kết quả là tuple các Detection Event; một event có thể khớp nhiều rule.

## 5. Decoder

Các chức năng:

- HTTP URL/percent decoding.
- HTTP form decoding khi Content-Type là `application/x-www-form-urlencoded`.
- HTML entity decoding trong HTTP body có Content-Type `text/html` hoặc `text/plain`.
- SMTP/MIME Base64 và Quoted-Printable theo header `Content-Transfer-Encoding`.
- Ghi nhận lỗi character decoding và lỗi dữ liệu đầu vào.

Dữ liệu gốc được giữ cùng dữ liệu đã giải mã:

| Field | Nội dung |
|---|---|
| `application.path` | URI gốc |
| `application.decoded_path` | URI đã percent-decode |
| `application.body` | HTTP body trước bước Decoder |
| `application.decoded_form` | Danh sách cặp tên–giá trị của HTTP form |
| `application.decoded_body` | Body đã giải mã |
| `application.raw_payload_b64` | Biểu diễn Base64 của payload bytes gốc |
| `decode_status` | `success`, `partial`, `error` hoặc `skipped` |
| `decode_errors` | Danh sách lỗi hoặc lý do bỏ qua decode |

HTTP form dùng danh sách cặp để giữ field trùng tên và giá trị rỗng.

`raw_payload_b64` là cách lưu bytes trong JSON, không phải encoding MIME của nội dung email.

## 6. Preprocessor

Preprocessor thực hiện:

- Chuẩn hóa tên transport/application protocol thành chữ hoa.
- Kiểm tra và chuẩn hóa IP.
- Kiểm tra port trong khoảng `0–65535`.
- Chuẩn hóa timestamp thành Unix seconds dạng số, hữu hạn và không âm.
- Kiểm tra độ dài packet/payload.
- Chuẩn hóa tên HTTP header thành chữ thường.
- Chuẩn hóa DNS query và bổ sung biểu diễn HTTP Host chữ thường.
- Giữ nguyên chữ hoa/thường của HTTP path.
- Chuẩn hóa object/list thiếu thành `{}` hoặc `[]`; field đơn thiếu dùng `null`.

Các field trạng thái:

| Field | Ý nghĩa |
|---|---|
| `preprocess_status` | `valid`, `partial` hoặc `invalid` |
| `processing_action` | `continue` hoặc `skip` |
| `reason` | Danh sách lý do xử lý |

`skip` là chỉ dẫn để bỏ qua bước tracking; event vẫn được ghi log.

Các field cần thiết để tạo flow, như IP, port, timestamp và packet length, được kiểm tra trước khi cập nhật thống kê.

## 7. Flow/Connection Tracker

### Nhận diện flow hai chiều

Flow được nhận diện bằng protocol và hai endpoint IP/port.
Hai chiều A→B và B→A thuộc cùng một flow.

Endpoint A/B được sắp xếp nhất quán:

- `forward`: A→B.
- `backward`: B→A.
- Endpoint A không nhất thiết là client.

Event được gắn thêm `flow_context` gồm `to_server`/`to_client`, trạng thái kết nối và `flow_id` để Core Engine đánh giá rule flow trực tiếp. Với TCP, bên gửi SYN đầu tiên là client; flow giữa dòng và UDP dùng bên gửi packet đầu tiên làm giá trị dự phòng nhất quán.

`flow_id` được tạo từ key hai chiều, timestamp bắt đầu và số phiên riêng của key.
Flow khác không làm thay đổi số phiên của key này.
Phiên mới dùng lại cùng 5-tuple có định danh riêng.

### TCP state

| State | Ý nghĩa |
|---|---|
| `NEW` | Flow vừa được tạo, chưa ghi nhận handshake đầy đủ |
| `HANDSHAKE` | Đang theo dõi SYN và SYN/ACK |
| `ESTABLISHED` | Đã ghi nhận SYN → SYN/ACK → ACK đúng chiều |
| `CLOSING` | Đã ghi nhận FIN, đang theo dõi đóng kết nối |
| `CLOSED` | FIN của cả hai chiều đã được ACK |
| `RESET` | Đã ghi nhận RST |

TCP packet không có payload vẫn được theo dõi và tính vào thống kê.

### UDP và timeout

UDP dùng state `ACTIVE` trong thời gian flow còn hoạt động.

- TCP và UDP có timeout riêng.
- Flow hết hạn khi thời gian im lặng lớn hơn timeout.
- PCAP dùng timestamp của packet để xét timeout.
- Bắt trực tiếp kiểm tra timeout định kỳ, kể cả khi không có packet mới.
- Flow CLOSED/RESET hoặc hết hạn được xuất và xóa khỏi active table.
- Khi kết thúc capture, các flow còn lại được xuất.

Flow hết hạn có state `EXPIRED` và lưu trạng thái trước đó trong `state_before_export`.

### Thống kê flow

| Nhóm | Fields |
|---|---|
| Định danh | `flow_id`, `protocol`, `application_protocol`, `endpoint_a`, `endpoint_b` |
| Thời gian | `start_time`, `last_seen`, `duration` |
| Tổng thể | `packet_count`, `byte_count` |
| Hai chiều | `forward_packet_count`, `backward_packet_count`, `forward_byte_count`, `backward_byte_count` |
| TCP | `SYN_count`, `ACK_count`, `FIN_count`, `RST_count`, `state` |

Quy ước:

- `byte_count` là tổng `len(packet)`, gồm các header hiện diện trong packet.
- `duration = last_seen - start_time`.
- Một packet SYN/ACK tăng cả `SYN_count` và `ACK_count`.
- Event lưu snapshot flow tại thời điểm xử lý; packet sau không sửa snapshot trước.

## 8. Core Engine và Snort rule

Core Engine tách việc nạp/parse/index rule khỏi quá trình đánh giá event:

- Rule Loader đọc nhiều file `.rules`, bỏ comment/dòng trống; cấu hình Core Engine cho phép vô hiệu hóa file hoặc rule theo SID.
- Parser/Validator tạo Internal Rule Object và phân loại `valid`, `invalid` hoặc `unsupported` kèm lý do.
- Repository/Indexer chọn candidate rule theo protocol và port trước khi matching.
- Matching Engine kiểm tra header, flow/state, content và packet/TCP.
- Validator từ chối TCP flag không hợp lệ và relative modifier không có content trước đó.
- Content Matcher backtrack khi occurrence đầu không thỏa `distance/within`.
- Application data được match riêng theo từng field, không nối path/body/query thành một buffer giả.
- Evaluation Engine trả mọi rule cùng match và theo dõi số event, candidate cùng số match.
- Detection Event Generator tạo output thống nhất cho bước alert/logging/response.

Phạm vi rule bắt buộc đã hỗ trợ:

| Nhóm | Thành phần |
|---|---|
| Header | `alert`, TCP/UDP, IPv4/CIDR, port đơn/range, `any`, `->`, `<>` |
| Identification | `msg`, `sid`, `rev` |
| Content | `content`, `nocase`, `offset`, `depth`, `distance`, `within` |
| Packet/TCP | `flags`, `dsize` |
| Flow | `to_server`, `to_client`, `established`, `not_established` |
| Classification | `classtype`, `priority` |

Rule hoặc keyword ngoài phạm vi được đánh dấu `unsupported` thay vì làm dừng engine. Detection Event gồm thông tin rule, timestamp, 5-tuple, protocol, application protocol, `flow_id`, content match và `matched_field` tương ứng.

## 9. Output

### Event output

Mỗi dòng trong `events.jsonl` là một event, gồm:

- Thông tin packet và kết quả parser.
- Dữ liệu decoded và trạng thái decode.
- Trạng thái preprocessing và lý do xử lý.
- `flow_id`, `direction`, `flow_context`, `track_status`.
- Snapshot `flow` nếu packet được tracking.
- `track_reason` khi tracking gặp dữ liệu không hợp lệ.

### Flow output

Mỗi dòng trong `flows.jsonl` là một flow đã được xuất.

| `export_reason` | Ý nghĩa |
|---|---|
| `connection_closed` | TCP CLOSED hoặc RESET |
| `idle_timeout` | Flow hết hạn do không có packet mới |
| `capture_end` | Xuất flow còn lại khi kết thúc capture |

## 10. Kiểm thử

### BT1

Các nhóm test parser nằm trong `TEST/BT1`:

- TCP handshake và TCP data.
- UDP.
- HTTP GET, POST và response.
- DNS query và response.
- SMTP command và response.
- Unknown protocol và malformed packet.

Test HTTP kiểm tra header name ở dạng chữ thường, phù hợp output sau Preprocessor.

Kết quả xác minh gần nhất ngày **02/11/2026**: **12/12 PASS**.

### BT2 và ánh xạ với đề

Số thứ tự thư mục được đặt theo thứ tự triển khai, nên có một số khác biệt với ID trong đề.

| Thư mục trong `TEST/BT2` | Nội dung | ID trong đề |
|---|---|---|
| `T01_HTTP_URL_decode` | Percent-decode URI, giữ URI gốc | T01 |
| `T02_HTTP_form_decode` | HTTP form, field trùng tên và giá trị rỗng | Bổ sung yêu cầu HTTP form |
| `T03_HTML_entity` | HTML entity decoding | T02 |
| `T04_SMTP_MIME` | SMTP Base64 và Quoted-Printable | T03 |
| `T05_Invalid_bytes` | UTF-8 lỗi, tiếp tục xử lý packet sau | T04 |
| `T06_Normalization` | Chuẩn hóa protocol, IP, port, timestamp, header và domain | T05 |
| `T07_Missing_field` | Field không bắt buộc bị thiếu hoặc null | T06 |
| `T08_Malformed_event` | Event lỗi, protocol chưa hỗ trợ và chính sách bỏ qua | T14 |
| `T09_TCP_handshake` | Handshake, cùng flow và direction hai chiều | T07, T08 |
| `T10_UDP_bidirectional` | DNS UDP query/response hai chiều | T08, T10 |
| `T11_Concurrent_flows` | Tách các flow xen kẽ, khác IP/port/protocol | T11 |
| `T12_TCP_close` | FIN close và RST | T09 |
| `T13_Idle_timeout` | Timeout, giải phóng bảng và phiên mới | T12 |
| `T14_Statistics` | Packet/byte/flag counters, duration và snapshot | T13 |

Các test dựa trên PCAP có script tạo dữ liệu, file PCAP, kết quả JSONL và `verify.py`.
Các test dùng event trực tiếp hoặc thời gian giả lập không cần PCAP.

Kết quả xác minh gần nhất ngày **02/11/2026**: **15/15 PASS**, gồm test HTTP form bổ sung.

### BT3 và ánh xạ với đề

| Thư mục trong `TEST/BT3` | Nội dung |
|---|---|
| `T01_Rule_loader` | Nạp rule hợp lệ, bỏ comment và dòng trống |
| `T02_Invalid_rule` | Rule sai cú pháp không làm dừng engine |
| `T03_Unsupported_keyword` | Keyword ngoài phạm vi được đánh dấu unsupported |
| `T04_Rule_header` | Parse TCP, IP/CIDR và port/range |
| `T05_Direction` | Direction `->` và `<>` |
| `T06_Indexer` | Candidate rules theo IP, TCP, UDP và any |
| `T07_Header_no_match` | Loại rule sai header trước content matching |
| `T08_Flow_state` | `flow:to_server,established` |
| `T09_Content_nocase` | Content phân biệt hoa thường và `nocase` |
| `T10_Offset_depth` | Giới hạn vùng bằng `offset/depth` |
| `T11_Distance_within` | Relative matching bằng `distance/within` |
| `T12_Flags_dsize` | TCP flags và payload size |
| `T13_Multiple_matches` | Một event khớp đồng thời nhiều rule |
| `T14_Detection_event` | Detection Event đầy đủ field bắt buộc và `matched_field` |

Mỗi thư mục T01–T14 có rule input, runner, kết quả JSONL và `verify.py` để tái hiện test độc lập.

Kết quả xác minh gần nhất ngày **10/11/2026**:

- **14/14** test case bắt buộc PASS.
- **15/15** verifier module và integration bổ sung PASS.
- Tổng cộng **29/29 verifier PASS**.
- Chi tiết nằm trong `TEST/BT3/README.md`.

### Ví dụ chạy test PCAP

```bash
python TEST/BT2/T09_TCP_handshake/generate_pcap.py

python main.py \
  --pcap TEST/BT2/T09_TCP_handshake/tcp_handshake.pcap \
  --output TEST/BT2/T09_TCP_handshake/result.jsonl \
  --flow-output TEST/BT2/T09_TCP_handshake/flows.jsonl

python TEST/BT2/T09_TCP_handshake/verify.py
```

### Ví dụ chạy test event trực tiếp

```bash
python TEST/BT2/T08_Malformed_event/verify.py
python TEST/BT2/T13_Idle_timeout/verify.py
python TEST/BT3/T14_Detection_event/run_test.py
python TEST/BT3/T14_Detection_event/verify.py
```

## 11. Giới hạn hiện tại

- Parser network hiện hỗ trợ IPv4.
- Không giải mã HTTPS/TLS, DoH/DoT hoặc dữ liệu mã hóa bằng mật mã.
- HTTP character decoding hiện dùng UTF-8; ASCII hợp lệ cũng được chấp nhận.
- SMTP/MIME hỗ trợ message đầy đủ trong một packet; chưa ghép TCP stream và chưa hỗ trợ MIME multipart.
- TCP tracking là trạng thái logic tối thiểu, chưa xác thực đầy đủ sequence/ACK của handshake.
- Protocol ứng dụng có thể được suy đoán theo port khi không có payload.
- Giới hạn Decoder được áp dụng sau parser, không phải giới hạn bộ nhớ toàn pipeline.
- Core Engine chỉ hỗ trợ phạm vi Snort rule bắt buộc nêu trên; chưa hỗ trợ PCRE, byte operations, TLS decryption hoặc plugin/Lua.
- Content matching dùng từng field application data trong normalized event, không match xuyên field và không tự ghép lại TCP stream.

## 12. Khai báo sử dụng AI

- **Công cụ:** ChatGPT/Codex.
- **Mục đích:** Hỗ trợ phân tích yêu cầu, thiết kế module, giải thích code, viết code, tạo test và rà soát lỗi.
- **Phần có sử dụng AI:** `main.py`, các module trong `src`, script kiểm thử trong `TEST` và nội dung README.
- Người nộp có trách nhiệm kiểm tra kết quả chạy thực tế, hiểu và giải thích được mã nguồn đã nộp.

## 13. BT4: Alert và Report

Pipeline: Detection Event -> Alert Manager -> Filter -> Aggregation -> SQLite.
Report chỉ đọc SQLite; không cần chạy lại packet hoặc rule matching.

### Cấu trúc

| File | Trách nhiệm |
|---|---|
| `src/alert/config.py` | Cấu hình, severity và chuẩn hóa thời gian |
| `src/alert/manager.py` | Validate, tạo Alert, filter và aggregation |
| `src/alert/repository.py` | Lưu/cập nhật và truy vấn SQLite |
| `src/report/generator.py` | Thống kê chung và xuất text/JSON |
| `report.py` | CLI tạo báo cáo từ DB hiện có |
| `config/alerts.json` | Cấu hình mẫu |
| `TEST/BT4` | TC01-TC14 và test tích hợp |

BT4 chỉ dùng thư viện chuẩn Python, không thêm package. Chạy pipeline PCAP vẫn
cần Scapy như BT1-BT3.

### Chạy end-to-end

```bash
python main.py \
  --pcap TEST/BT2/T01_HTTP_URL_decode/http_url_decode.pcap \
  --rules TEST/BT3/Main_integration/input.rules \
  --alert-config config/alerts.json \
  --output output/events.jsonl \
  --flow-output output/flows.jsonl \
  --detection-output output/detections.jsonl

python report.py --config config/alerts.json \
  --text-output output/report.txt \
  --json-output output/report.json
```

`--alert-db` của main hoặc `--db` của report ghi đè đường dẫn trong config.
Đường dẫn storage_path tương đối trong JSON được tính từ thư mục chứa JSON.
Database mặc định là `output/alerts.db`; không truncate khi khởi động lại.

```bash
python report.py --db output/alerts.db \
  --from '2026-11-29T00:00:00+07:00' \
  --to '2026-11-29T23:59:59+07:00' \
  --severity HIGH --sid 101501 --src-ip 10.0.0.1 --top-n 5
```

from/to nhận Unix seconds hoặc ISO 8601. ISO không có timezone được hiểu là UTC;
báo cáo hiển thị giờ UTC. Có thêm `--dst-ip` để lọc destination.

### Cấu hình và hành vi

- Severity gồm LOW, MEDIUM, HIGH, CRITICAL. Mapping mặc định: priority 1 -> HIGH,
  2 -> MEDIUM, 3 -> LOW; priority thiếu/ngoài mapping -> MEDIUM.
- Có thể đổi severity_mapping, default_severity, minimum_severity,
  suppressed_sids, aggregation_enabled, aggregation_window, storage_path và
  report_top_n trong JSON. Cấu hình sai bị từ chối trước khi ghi output.
- Alert có UUID riêng, first_seen, last_seen, count và metadata Detection Event.
  Event sai trả rejected kèm reason; lỗi lưu DB trả error và được in warning.
- Filter severity/SID chạy trước aggregation; alert bị lọc không lưu và không in
  dưới dạng cảnh báo thông thường. Detection Event gốc vẫn được ghi JSONL.
- Window cố định tính từ first_seen, đúng biên vẫn thuộc nhóm. Khóa nhóm gồm
  SID/src_ip/dst_ip và phân biệt severity/protocol/application_protocol/classtype.
  Event tới trước first_seen tạo nhóm riêng. Metadata port/flow/match của nhóm
  lấy từ detection đầu; count và last_seen được cập nhật.
- Query/report chọn nhóm có first_seen trong [from,to], tính cả hai biên.
  total_alerts là số nhóm; total_events cộng toàn bộ count của các nhóm này,
  có thể gồm detection ngoài khoảng nếu nhóm cắt ngang biên thời gian.
- Phân bố severity, SID/classtype, protocol và Top-N IP đếm nhóm. Bucket giờ UTC
  dùng first_seen. Không phân bổ ngược count vào từng giờ detection.
- Report trả báo cáo rỗng hợp lệ khi query không có dữ liệu. DB phải tồn tại;
  report mở read-only và không tạo DB mới khi gõ sai đường dẫn.

### Kiểm thử và AI

```bash
python TEST/BT4/run_all.py
```

Mỗi TC có verifier và result.json. summary.json lưu output/exit code thật của lần
chạy cả bộ; xem `TEST/BT4/README.md` cho ánh xạ đề và các trường hợp biên.
Code BT4, CLI, cấu hình, test và tài liệu có ChatGPT/Codex hỗ trợ, theo khai báo AI
ở mục 12; người nộp cần hiểu và giải thích được code.
