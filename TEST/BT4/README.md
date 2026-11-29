# Kiểm thử Bài tập 4

Chạy từ thư mục gốc với Python có Scapy (cho test tích hợp PCAP):

```bash
python TEST/BT4/run_all.py
```

Mỗi verifier dùng SQLite tạm và timestamp cố định. `result.json` trong từng
folder là bằng chứng kết quả sau khi assertion thành công; `summary.json` lưu
stdout, stderr và exit code thật của lần chạy cả bộ. Script không dùng DB ở output.
Test lỗi sẽ exit khác 0; không dùng `python -O` vì verifier sử dụng assert.

| ID | Folder | Nội dung |
|---|---|---|
| TC01 | TC01_Valid_event | Alert đầy đủ, ID duy nhất, normalize, không sửa input |
| TC02 | TC02_Severity_mapping | Mapping tùy chỉnh và fallback priority |
| TC03 | TC03_Invalid_event | Event thiếu/sai, tiếp tục sau lỗi, báo lỗi DB |
| TC04 | TC04_Severity_filter | Dưới ngưỡng không lưu; đúng ngưỡng được lưu |
| TC05 | TC05_SID_filter | Suppression SID |
| TC06 | TC06_Distinct_events | SID/IP/severity/protocol/classtype khác không gộp sai |
| TC07 | TC07_Aggregation_window | Count, biên window, snapshot, restart |
| TC08 | TC08_Outside_window | Window cố định, ngoài window, event tới sớm |
| TC09 | TC09_Repository | Round-trip đủ field, update, restart, config lỗi |
| TC10 | TC10_Query | Khoảng thời gian, mọi filter, SQL injection, khoảng sai |
| TC11 | TC11_Severity_statistics | Số nhóm, tổng count, severity, báo cáo rỗng |
| TC12 | TC12_Top_SID_IP | Top-N SID/IP, classtype, tie ổn định, top_n lỗi |
| TC13 | TC13_Protocol_time | TCP/UDP, HTTP/DNS, biên giờ UTC |
| TC14 | TC14_Report_output | Text/JSON nhất quán, rỗng, trùng output |
| Bổ sung | Integration | PCAP -> Alert -> Report, restart, filter console, path guards |

Chạy riêng một case:

```bash
python TEST/BT4/TC07_Aggregation_window/verify.py
```

## Quy tắc cần biết khi đọc kết quả

- Aggregation dùng window cố định, tính từ first_seen; đúng biên còn thuộc nhóm.
- Event tới trước first_seen tạo nhóm riêng; last_seen không giảm.
- Query/report chọn nhóm bằng first_seen trong khoảng đóng [from,to].
- Các phân bố/Top-N/bucket giờ đếm nhóm, không nhân count.
- total_events cộng toàn bộ count của nhóm được chọn; có thể bao gồm detection
  nằm ngoài khoảng thời gian nếu nhóm cắt ngang biên. Không lưu lịch sử từng
  detection trong alert repository; file detections.jsonl vẫn do pipeline ghi.
- Metadata port/flow/match info trong nhóm lấy từ detection đầu; last_seen và
  count được cập nhật. Khóa nhóm còn phân biệt severity, protocol,
  application_protocol và classtype để không mất phân loại khi báo cáo.

Kết quả tổng kết phải đọc từ summary.json mới sinh, không suy ra chỉ từ README.
