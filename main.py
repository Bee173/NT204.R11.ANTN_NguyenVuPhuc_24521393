import argparse
import math
import sqlite3
import time
from itertools import count
from pathlib import Path
from threading import Event, Lock, Thread

from src.alert.config import check_paths, database_paths, load_config
from src.alert.manager import AlertManager
from src.alert.repository import AlertRepository
from src.capture import capture_live, capture_pcap
from src.core_engine.core_engine import CoreEngine
from src.pipeline import parse_packet
from src.decoder import decode_event
from src.preprocessor import preprocess_event
from src.flow_tracker import FlowTracker
from src.logger import prepare_output, log_event


def positive_timeout(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("Timeout must be positive and finite")
    return number


def positive_integer(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("Value must be greater than 0")
    return number


def build_parser():
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface")
    source.add_argument("--pcap")
    parser.add_argument("--output", default="output/events.jsonl")
    parser.add_argument("--flow-output", default="output/flows.jsonl")
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--tcp-timeout", type=positive_timeout, default=120)
    parser.add_argument("--udp-timeout", type=positive_timeout, default=30)
    parser.add_argument(
        "--max-decode-bytes", type=positive_integer, default=1048576
    )
    parser.add_argument(
        "--max-form-fields", type=positive_integer, default=1000
    )
    parser.add_argument("--allow-invalid", action="store_true")
    parser.add_argument("--allow-unsupported", action="store_true")
    parser.add_argument(
        "--rules",
        nargs="+",
        help="Snort rule files used by the Core Engine",
    )
    parser.add_argument(
        "--detection-output",
        default="output/detections.jsonl",
        help="JSONL output for Detection Events",
    )
    parser.add_argument("--alert-config", help="JSON configuration for BT4 alerts")
    parser.add_argument("--alert-db", help="Override the SQLite alert storage path")
    return parser


def evaluate_event(engine, event):
    if (
        engine is None
        or not isinstance(event, dict)
        or event.get("processing_action") != "continue"
    ):
        return ()
    return engine.process_event(event)


def main():
    parser = build_parser()
    args = parser.parse_args()

    if (args.alert_config or args.alert_db) and not args.rules:
        parser.error("--alert-config/--alert-db require --rules")
    try:
        config = load_config(args.alert_config) if args.rules else None
    except (OSError, ValueError) as error:
        parser.error(str(error))
    outputs = [args.output, args.flow_output]
    if args.rules:
        config.storage_path = args.alert_db or config.storage_path
        outputs += [args.detection_output, config.storage_path]
    inputs = [path for path in [args.pcap, args.alert_config, *(args.rules or [])] if path]
    try:
        check_paths(outputs, inputs)
        if config is not None:
            check_paths(database_paths(config.storage_path), inputs + outputs[:-1])
    except (OSError, ValueError) as error:
        parser.error(str(error))

    repository = None
    alert_manager = None
    if config is not None:
        try:
            repository = AlertRepository(config.storage_path)
        except (OSError, ValueError, sqlite3.Error) as error:
            parser.error(f"alert storage: {error}")
        alert_manager = AlertManager(repository, config)

    prepare_output(args.output)
    prepare_output(args.flow_output)

    engine = None
    if args.rules:
        prepare_output(args.detection_output)
        engine = CoreEngine.from_rule_files(args.rules)
        for issue in engine.load_issues:
            print(f"[RULE LOAD WARNING] {issue.source}: {issue.reason}")
        for rule in engine.rejected_rules:
            reasons = ", ".join(rule.reasons) or "disabled"
            print(
                f"[RULE {rule.status.value.upper()}] "
                f"{rule.source}:{rule.line_number}: {reasons}"
            )

    packet_counter = count(1)
    tracker = FlowTracker(args.tcp_timeout, args.udp_timeout)
    lock = Lock()
    stop_timer = Event()

    def write_finished():
        for flow in tracker.drain_finished():
            log_event(flow, args.flow_output)

    def handle_packet(packet):
        packet_id = next(packet_counter)
        event = parse_packet(packet, packet_id)
        event["packet_length"] = len(packet)
        event = decode_event(event, config={
            "max_decode_bytes": args.max_decode_bytes,
            "max_form_fields": args.max_form_fields,
        })
        event = preprocess_event(event, config={
            "skip_invalid": not args.allow_invalid,
            "skip_unsupported": not args.allow_unsupported,
        })

        detections = ()
        alerts = []
        with lock:
            # PCAP dùng timestamp packet; live dùng thời gian hiện tại.
            now = time.time() if args.interface else event.get("timestamp")
            if now is not None:
                tracker.expire_flows(now)

            event = tracker.track_event(event)

            detections = evaluate_event(engine, event)
            for detection in detections:
                log_event(detection, args.detection_output)
                result = alert_manager.process(detection)
                if result["alert"] is not None:
                    alerts.append(result)
                elif result["status"] in {"error", "rejected"}:
                    print(f"[ALERT WARNING] {result['reason']}")

            # Xuất ngay flow vừa CLOSED/RESET.
            if now is not None:
                tracker.expire_flows(now)

            write_finished()
            log_event(event, args.output)

        print(
            f"[{packet_id}] "
            f"{event.get('src_ip')} -> {event.get('dst_ip')} "
            f"{event.get('transport_protocol')} "
            f"{event.get('application_protocol')}"
        )
        for result in alerts:
            alert = result["alert"]
            print(
                f"[ALERT] sid={alert['sid']} severity={alert['severity']} "
                f"status={result['status']} count={alert['count']} "
                f"msg={alert['msg']} "
                f"{alert['src_ip']}:{alert['src_port']} -> "
                f"{alert['dst_ip']}:{alert['dst_port']}"
            )

    def check_live_timeout():
        while not stop_timer.wait(1):
            with lock:
                tracker.expire_flows(time.time())
                write_finished()

    timer = None
    if args.interface:
        timer = Thread(target=check_live_timeout, daemon=True)
        timer.start()

    try:
        if args.interface:
            capture_live(args.interface, handle_packet, args.count)
        else:
            capture_pcap(args.pcap, handle_packet)
    except KeyboardInterrupt:
        print("\nStopping capture")
    finally:
        stop_timer.set()
        if timer is not None:
            timer.join()

        try:
            with lock:
                tracker.flush()
                write_finished()
        finally:
            if repository is not None:
                repository.close()


if __name__ == "__main__":
    main()
