"""Sniff packets, print each completed flow's features as a JSON line.

    sudo .venv/bin/python -m sniffer.main -i eth0 [--predict]
    .venv/bin/python -m sniffer.main -r capture.pcap [--predict]
"""

import argparse
from contextlib import nullcontext, suppress
import json
import math
from pathlib import Path
import signal
import sys
import threading
import time

from sniffer.capture import start_capture
from sniffer.extractor import FlowTable, parse
from ml_engine.datasets import DATASETS, DEFAULT_INFERENCE_DATASET


def run(packets, on_flow, termination_grace=5.0, diagnostics=None,
        *, on_batch=None, batch_size=32, batch_max_wait_usec=20_000):
    """Feed packets (None = idle tick) through a FlowTable, calling on_flow (or on_batch) per completed flow."""
    table, last_sweep, watermark = FlowTable(termination_grace), 0, 0
    sweep_interval = min(1_000_000, max(100_000, table.grace))
    pending, batch_started = [], 0
    counters = {"packets_read": 0, "packets_parsed": 0, "non_ipv4_or_fragmented_packets_excluded": 0,
                "out_of_order_packets": 0}

    def flush_pending():
        nonlocal batch_started
        if not pending:
            return
        if on_batch is not None:
            on_batch(pending)
        else:
            for item in pending:
                on_flow(item)
        pending.clear()
        batch_started = 0

    with suppress(KeyboardInterrupt):
        for pkt in packets:
            if pkt is None:  # live capture idle: use the wall clock
                now, done = round(time.time() * 1_000_000), []
            else:
                counters["packets_read"] += 1
                p = parse(pkt)
                if p is None:
                    counters["non_ipv4_or_fragmented_packets_excluded"] += 1
                    ts = pkt[2] if isinstance(pkt, tuple) and len(pkt) == 3 else pkt.time
                    now, done = round(ts * 1_000_000), []
                else:
                    counters["packets_parsed"] += 1
                    now, done = p.ts, table.add(p)
                counters["out_of_order_packets"] += now < watermark
            watermark = max(watermark, now)
            if now - last_sweep >= sweep_interval:
                done += table.expire(now)
                last_sweep = now
            for features in done:
                features["flow_emitted_usec"] = max(features["flow_emitted_usec"], watermark)
                if on_batch is None:
                    on_flow(features)
                else:
                    if not pending:
                        batch_started = watermark
                    pending.append(features)
            if on_batch is not None and pending and (
                len(pending) >= batch_size or pkt is None or watermark - batch_started >= batch_max_wait_usec
            ):
                flush_pending()
    flushed = table.flush(watermark)
    if on_batch is None:
        for features in flushed:
            on_flow(features)
    else:
        pending.extend(flushed)
        flush_pending()
    if diagnostics is not None:
        diagnostics.update(counters, **table.stats)


_DEFAULT_RUN = run


def linger(dispatcher, seconds):
    deadline = time.monotonic() + seconds
    with suppress(KeyboardInterrupt):
        while time.monotonic() < deadline:
            dispatcher.check_health()
            time.sleep(0.1)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-i", "--iface", help="live capture interface (needs root/CAP_NET_RAW)")
    source.add_argument("-r", "--pcap", help="read a pcap/pcapng file instead")
    parser.add_argument("-f", "--filter", help="BPF capture filter, e.g. 'not port 22'")
    parser.add_argument("--predict", action="store_true",
                        help="classify each flow with the unified model (detection only, no blocking)")
    parser.add_argument("--dataset", choices=tuple(DATASETS), default=DEFAULT_INFERENCE_DATASET,
                        help="explicit model override for baseline comparisons")
    parser.add_argument("--termination-grace", type=float, default=5.0,
                        help="seconds a torn-down TCP flow stays idle before it is emitted (default 5)")
    response = parser.add_argument_group("local response simulation")
    response.add_argument("--respond", action="store_true",
                          help="queue detections and log dry-run firewall decisions; requires --predict")
    response.add_argument("--alert-log", type=Path, default=Path("runtime/alerts.jsonl"))
    response.add_argument("--queue-size", type=int, default=4096)
    response.add_argument("--response-confidence", type=float, default=0.90)
    response.add_argument("--response-min-flows", type=int, default=3)
    response.add_argument("--response-window", type=float, default=60)
    response.add_argument("--no-burst-rules", action="store_true",
                          help="disable cross-flow auth/flood burst rules (pure ML mode)")
    response.add_argument("--auth-burst-flows", type=int, default=10)
    response.add_argument("--flood-burst-flows", type=int, default=30)
    response.add_argument("--burst-window", type=float, default=10.0)
    response.add_argument("--clock-mode", choices=("monotonic", "event_time"), default="monotonic",
                          help="policy window clock; event_time requires offline --pcap and --respond")
    response.add_argument("--block-seconds", type=float, default=900)
    response.add_argument("--api-url", type=str, default=None,
                          help="optional backend API URL to ingest alerts (e.g. http://localhost:8000)")
    response.add_argument("--sensor-id", default=None, help="sensor identity; defaults to SENSOR_ID or sensor-local")
    response.add_argument("--outbox", type=Path, default=None, help="durable API outbox path")
    response.add_argument("--linger-seconds", type=float, default=0,
                          help="keep response simulation/API polling alive after PCAP EOF (0–3600 seconds)")
    response.add_argument("--protect", action="append", default=[], metavar="IPv4/CIDR",
                          help="protect an admin/gateway/DNS address or CIDR; repeat as needed")
    response.add_argument("--enforce", action="store_true",
                          help="execute nftables rules through the privileged helper; requires --respond")
    response.add_argument("--helper-socket", type=Path, default=Path("runtime/fw_helper.sock"),
                          help="Unix socket path for backend.fw_helper (default runtime/fw_helper.sock)")
    response.add_argument("--max-blocks", type=int, default=None,
                          help="maximum concurrent blocks (default 4096 in dry_run, 256 in enforced)")
    response.add_argument("--allow-unprotected-lab", action="store_true",
                          help="permit --enforce in an isolated netns lab without explicit --protect")
    args = parser.parse_args(argv)
    if args.respond and not args.predict:
        parser.error("--respond requires --predict")
    if args.enforce and not args.respond:
        parser.error("--enforce requires --respond")
    if args.enforce and args.clock_mode == "event_time":
        parser.error("--enforce cannot be combined with --clock-mode event_time")
    if args.allow_unprotected_lab and not args.enforce:
        parser.error("--allow-unprotected-lab requires --enforce")
    if args.enforce and not args.protect and not args.allow_unprotected_lab:
        parser.error("--enforce requires at least one --protect <IPv4/CIDR> or --allow-unprotected-lab")
    if args.clock_mode == "event_time" and (not args.pcap or not args.respond):
        parser.error("--clock-mode event_time requires offline --pcap and --respond")
    if not math.isfinite(args.termination_grace) or args.termination_grace < 0:
        parser.error("--termination-grace must be finite and nonnegative")
    if args.api_url and not args.respond:
        parser.error("--api-url requires --respond")
    if not math.isfinite(args.linger_seconds) or not 0 <= args.linger_seconds <= 3600:
        parser.error("--linger-seconds must be between 0 and 3600")
    if args.linger_seconds and (not args.pcap or not args.respond):
        parser.error("--linger-seconds requires offline --pcap and --respond")

    dispatcher = None
    if args.respond:
        from backend.firewall import FirewallController
        from backend.worker import ResponseDispatcher
        from sniffer.events import DetectionEvent, EventValidationError
        from sniffer.rules import ResponsePolicy
        try:
            policy = ResponsePolicy(
                args.response_confidence, args.response_min_flows, args.response_window,
                clock_mode=args.clock_mode, burst_rules=not args.no_burst_rules,
                auth_burst_flows=args.auth_burst_flows, flood_burst_flows=args.flood_burst_flows,
                burst_window_seconds=args.burst_window,
            )
            if args.enforce:
                from backend.fw_client import FwHelperClient
                firewall = FirewallController(
                    protected=args.protect, duration_seconds=args.block_seconds,
                    max_blocks=args.max_blocks, mode="enforced",
                    helper_client=FwHelperClient(args.helper_socket),
                    allow_unprotected=args.allow_unprotected_lab,
                )
            else:
                firewall = FirewallController(
                    protected=args.protect, duration_seconds=args.block_seconds,
                    max_blocks=args.max_blocks,
                )
            dispatcher = ResponseDispatcher(args.alert_log, capacity=args.queue_size,
                                            policy=policy, firewall=firewall, api_url=args.api_url,
                                            sensor_id=args.sensor_id, outbox_path=args.outbox)
        except ValueError as exc:
            parser.error(str(exc))

    if args.predict:
        from ml_engine.predictor import FeatureValidationError, _load_model, predict, predict_batch
        bundle = _load_model(args.dataset)
        if dispatcher is not None:
            model_sha256 = bundle["_artifact_sha256"]

    inference_errors = 0

    def emit_flow(features, prediction):
        if dispatcher is not None:
            try:
                event = DetectionEvent.from_flow(features, prediction, model_scope=args.dataset,
                    model_sha256=model_sha256, source="pcap" if args.pcap else "live")
            except EventValidationError as exc:
                print(f"Dropped invalid response event: {exc}", file=sys.stderr)
            else:
                if not dispatcher.publish(event):
                    print("Response queue full: dropped incoming event", file=sys.stderr)
        return json.dumps({**features, **prediction})

    def on_flow(features):
        nonlocal inference_errors
        if args.predict:
            try:
                prediction = predict(features, dataset=args.dataset)
            except FeatureValidationError as exc:
                inference_errors += 1
                print(f"Dropped invalid flow: {exc}", file=sys.stderr)
                return
            except Exception as exc:
                inference_errors += 1
                print(f"Dropped flow due to inference error ({type(exc).__name__}): {exc}", file=sys.stderr)
                return
            print(emit_flow(features, prediction), flush=True)
            return
        print(json.dumps(features), flush=True)

    def on_batch(flows):
        if not flows:
            return
        if args.predict:
            try:
                predictions = predict_batch(flows, dataset=args.dataset)
            except Exception:
                for flow in flows:
                    on_flow(flow)
                return
            lines = [emit_flow(flow, pred) for flow, pred in zip(flows, predictions)]
        else:
            lines = [json.dumps(flow) for flow in flows]
        if lines:
            sys.stdout.write("\n".join(lines) + "\n")
            sys.stdout.flush()

    is_main_thread = threading.current_thread() is threading.main_thread()
    interrupted = False
    previous_sigterm = signal.getsignal(signal.SIGTERM) if is_main_thread else None
    previous_sigint = signal.getsignal(signal.SIGINT) if is_main_thread else None

    def handle_stop(signum, frame):
        nonlocal interrupted
        interrupted = True
        if signum == signal.SIGTERM and is_main_thread:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if signum == signal.SIGINT and callable(previous_sigint):
            previous_sigint(signum, frame)
        raise KeyboardInterrupt()

    if is_main_thread:
        signal.signal(signal.SIGTERM, handle_stop)
        if previous_sigint is not signal.SIG_IGN:
            signal.signal(signal.SIGINT, handle_stop)
    try:
        response_context = dispatcher if dispatcher is not None else nullcontext()
        with response_context:
            with suppress(KeyboardInterrupt):
                if run is _DEFAULT_RUN:
                    run(start_capture(args.iface, args.pcap, args.filter), on_flow,
                        args.termination_grace, on_batch=on_batch)
                else:
                    run(start_capture(args.iface, args.pcap, args.filter), on_flow, args.termination_grace)
                if args.linger_seconds and not interrupted:
                    print(f"Replay complete; sensor stays available for {args.linger_seconds:g} seconds. Ctrl+C to stop.",
                          file=sys.stderr, flush=True)
                    linger(dispatcher, args.linger_seconds)
            if is_main_thread:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if dispatcher is not None:
            print("Response summary: " + json.dumps(dispatcher.stats()), file=sys.stderr)
        if args.predict and inference_errors:
            print(f"Inference summary: dropped_flows={inference_errors}", file=sys.stderr)
    finally:
        if is_main_thread:
            signal.signal(signal.SIGTERM, previous_sigterm)
            if previous_sigint is not signal.SIG_IGN:
                signal.signal(signal.SIGINT, previous_sigint)


if __name__ == "__main__":
    main()
