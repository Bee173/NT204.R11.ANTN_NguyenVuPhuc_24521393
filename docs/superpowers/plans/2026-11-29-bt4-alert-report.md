# BT4 Alert and Report Implementation Plan

> **For agentic workers:** Use executing-plans to implement this plan task-by-task.

**Goal:** Hoàn thiện Alert/Report theo BT4.pdf, dễ đọc và dễ tái hiện.

**Architecture:** Alert Manager nhận dictionary Detection Event; SQLite lưu nhóm.
Report đọc các nhóm đã lưu, tạo dictionary thống kê rồi xuất text/JSON.

**Tech Stack:** Python >=3.10, sqlite3, dataclasses, unittest/assert; Scapy có sẵn
cho kiểm thử pipeline BT1-BT3.

**Spec:** `docs/superpowers/specs/2026-11-29-bt4-alert-report-design.md`

## Global Constraints

- Không thêm dependency cho BT4, không thay rule matching.
- Commit riêng task/test, identity Ber; commit/push khoảng 7-10 phút thực tế.
- Không stage thay đổi có sẵn của người dùng.
- Chỉ claim thành công sau khi chạy và đọc kết quả kiểm thử.

## Review Focus

- Event lỗi và config lỗi: có lý do, không lưu alert sai.
- Window boundary, tới lệch thứ tự, khởi động lại: count và nhóm ổn định.
- Query thời gian: chọn theo first_seen và ghi rõ ý nghĩa tổng count.
- Metadata khác severity/protocol/classtype: không gom mất phân loại.
- Path trùng input/database hoặc text/JSON trùng nhau: từ chối trước khi ghi.

## Tasks

### 1. Repository và cấu hình

Files: `src/alert/{__init__,config,repository}.py`, `TEST/BT4/support.py`.
Interfaces: AlertConfig; load_config(path); AlertRepository.save(alert),
find_group(alert,window), query(from_time,to_time,severity,sid,src_ip,dst_ip),close.

- [ ] Viết và chạy test persistence, query, config lỗi trước implementation.
- [ ] Implement dataclass và SQLite SQL có tham số, kiểm tra round-trip.
- [ ] Chạy test, xem diff, commit/push task.

### 2. Alert Manager

File: `src/alert/manager.py`; consumes config/repository, produces
AlertManager(repository,config).process(detection) -> status/reason/alert dict.

- [ ] Viết test TC01-TC08; chạy thấy fail vì chưa có manager.
- [ ] Implement validation, UUID, severity, filter, aggregation.
- [ ] Chạy test gồm boundary, out-of-order, restart, xem diff, commit/push task.

### 3. Report generator

Files: `src/report/{__init__,generator}.py`; produces generate_report,
format_report, write_report. Input là list alert từ repository và khoảng thời gian.

- [ ] Viết TC11-TC14, chạy fail trước implementation.
- [ ] Implement counts, Top-N, UTC buckets, text/JSON, report rỗng.
- [ ] Chạy tests; xem diff, commit/push task.

### 4. CLI và pipeline

Files: `main.py`, `report.py`, config mẫu; consumes các interface ở task 1-3.

- [ ] Viết test CLI và PCAP end-to-end; chạy fail trước implementation.
- [ ] Thêm --alert-config/--alert-db; khởi tạo repository khi có --rules,
  process detection và đóng DB khi kết thúc. CLI report read-only và path guards.
- [ ] Chạy integration, config/path errors; xem diff, commit/push task.

### 5. Evidence TC01-TC14

Files: `TEST/BT4/TC01_*` đến `TC14_*`, mỗi folder có verify.py và result.json.

- [ ] Chạy từng test, kiểm tra assertion và lưu kết quả chạy thực tế.
- [ ] Commit/push RIÊNG từng test, không gộp TC01-TC14.

### 6. Hồi quy và tài liệu

Files: `TEST/BT4/README.md`, `README.md`.

- [ ] Chạy toàn bộ BT4, 55 verifier BT1-BT3 trên bản sao tạm.
- [ ] Cập nhật cách chạy, config, quy tắc window/count/thời gian, khai báo AI.
- [ ] Review toàn bộ diff bằng reviewer độc lập; fix quan trọng theo RED/GREEN.
- [ ] Commit/push docs và fixes cần thiết, fast-forward main và push main.
