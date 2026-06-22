#!/usr/bin/env python3
import argparse
import os
import signal
import sys
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from collector.bpf_loader import BPFLoader
from collector.aggregator import Aggregator
from collector.flamegraph import FlameGraphCollector, FlameGraphRenderer
from collector.anomaly import AnomalyDetector, LEVEL_CRITICAL, LEVEL_WARNING


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0:
            return f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}PB"


def render_dashboard(agg, loader, anomaly, mode, top_n, alerts_buffer):
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
    else:
        sys.stdout.write("\n" + "=" * 90 + "\n")

    s = agg.summary()
    ds = loader.dispatcher_stats
    kd = loader.get_kernel_drops()
    ast = anomaly.stats

    total_kernel_drops = sum(v["total"] for v in kd.values())

    header = (
        f"eBPF SysMonitor | Events: {s['total_events']} | "
        f"Rate: {s['events_per_sec']}/s | "
        f"Open: {s['open_events']} Read: {s['read_events']} "
        f"Write: {s['write_events']} Connect: {s['connect_events']} | "
        f"Elapsed: {s['elapsed_sec']}s"
    )
    sys.stdout.write(header + "\n")

    health_parts = []
    if total_kernel_drops > 0:
        health_parts.append(f"KERNEL_DROP: {total_kernel_drops}")
    if ds["total_dropped_queue"] > 0:
        health_parts.append(f"QUEUE_DROP: {ds['total_dropped_queue']}")
    if ds["queue_size"] > ds["queue_capacity"] // 2:
        health_parts.append(f"QUEUE_PRESSURE: {ds['queue_size']}/{ds['queue_capacity']}")
    if ast["learning"]:
        health_parts.append(f"LEARNING: {ast['learning_remaining_sec']:.0f}s")

    if health_parts:
        sys.stdout.write(f"  \u26a0 {', '.join(health_parts)}\n")
    else:
        sys.stdout.write("  \u2713 No data loss detected | Anomaly detection active\n")

    recent_alerts = anomaly.get_unread_alerts()
    alerts_buffer.extend(recent_alerts)

    if alerts_buffer:
        critical = [a for a in alerts_buffer if a.level == LEVEL_CRITICAL]
        warnings = [a for a in alerts_buffer if a.level == LEVEL_WARNING]
        sys.stdout.write(f"  \U0001f6a8 {len(critical)} CRITICAL  \u26a0 {len(warnings)} WARNING\n")
        for alert in alerts_buffer[-5:]:
            ts = time.strftime("%H:%M:%S", time.localtime(alert.timestamp))
            sys.stdout.write(f"  {alert.icon} [{ts}] {alert.level}: {alert.message}\n")
            if alert.details.get("suggestion"):
                sys.stdout.write(f"    \u2192 {alert.details['suggestion']}\n")
        if len(alerts_buffer) > 5:
            sys.stdout.write(f"  ... and {len(alerts_buffer) - 5} more alerts\n")
        alerts_buffer.clear()

    sys.stdout.write("-" * 90 + "\n")

    if mode in ("all", "file"):
        sys.stdout.write(f"\n{'TOP PROCESSES BY FILE OPEN':^90}\n")
        sys.stdout.write(f"{'PID':>8} {'COMM':<16} {'OPENS':>8} {'UNIQUE':>8}\n")
        sys.stdout.write("-" * 90 + "\n")
        for stat in agg.top_processes_by_open(top_n):
            sys.stdout.write(f"{stat.pid:>8} {stat.comm:<16} {stat.open_count:>8} {stat.unique_files:>8}\n")

        sys.stdout.write(f"\n{'TOP FILES BY OPEN COUNT':^90}\n")
        sys.stdout.write(f"{'FILENAME':<55} {'OPENS':>8} {'PROCS':>8}\n")
        sys.stdout.write("-" * 90 + "\n")
        for stat in agg.top_files_by_open(top_n):
            fname = stat.filename[:53] if len(stat.filename) > 53 else stat.filename
            sys.stdout.write(f"{fname:<55} {stat.open_count:>8} {stat.unique_processes:>8}\n")

    if mode in ("all", "io"):
        sys.stdout.write(f"\n{'TOP PROCESSES BY I/O THROUGHPUT':^90}\n")
        sys.stdout.write(f"{'PID':>8} {'COMM':<16} {'READ':>10} {'WRITE':>10} {'R-BYTES':>10} {'W-BYTES':>10}\n")
        sys.stdout.write("-" * 90 + "\n")
        for stat in agg.top_processes_by_io(top_n, mode="total"):
            sys.stdout.write(
                f"{stat.pid:>8} {stat.comm:<16} "
                f"{stat.read_count:>10} {stat.write_count:>10} "
                f"{fmt_bytes(stat.read_bytes):>10} {fmt_bytes(stat.write_bytes):>10}\n"
            )

    if mode in ("all", "conn"):
        sys.stdout.write(f"\n{'TOP IP ADDRESSES BY CONNECTION COUNT':^90}\n")
        sys.stdout.write(f"{'IP ADDRESS':<20} {'CONNS':>8} {'PROCS':>8}\n")
        sys.stdout.write("-" * 90 + "\n")
        for stat in agg.top_ips_by_conn(top_n):
            sys.stdout.write(f"{stat.ip:<20} {stat.conn_count:>8} {stat.unique_processes:>8}\n")

    if kd and any(v["delta"] > 0 for v in kd.values()):
        sys.stdout.write(f"\n{'KERNEL DROP DETAILS (since last refresh)':^90}\n")
        sys.stdout.write("-" * 90 + "\n")
        for evt_name, info in kd.items():
            if info["delta"] > 0:
                sys.stdout.write(f"  {evt_name:<12} dropped {info['delta']} events (total: {info['total']})\n")

    sys.stdout.write("-" * 90 + "\n")
    sys.stdout.write("Press Ctrl+C to stop.\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(
        description="eBPF System Call Monitor - Real-time syscall aggregation with eBPF",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  all    - Show all statistics (default)
  file   - Show file open statistics only
  io     - Show I/O throughput statistics only
  conn   - Show network connection statistics only

Examples:
  sudo python3 main.py                       # Monitor all syscalls
  sudo python3 main.py -m file -n 20         # Top 20 file-open processes
  sudo python3 main.py -m conn               # Connection statistics only
  sudo python3 main.py -i 2                  # Refresh every 2 seconds
  sudo python3 main.py --flame flame.svg     # Generate flame graph
  sudo python3 main.py --flame flame.svg -F 30  # Flame graph every 30s
""",
    )
    parser.add_argument("-m", "--mode", choices=["all", "file", "io", "conn"], default="all", help="Display mode (default: all)")
    parser.add_argument("-n", "--top", type=int, default=10, help="Top N entries to display (default: 10)")
    parser.add_argument("-i", "--interval", type=float, default=1.0, help="Dashboard refresh interval in seconds (default: 1.0)")
    parser.add_argument(
        "-t",
        "--tracepoints",
        nargs="+",
        choices=["openat", "read", "write", "connect"],
        default=["openat", "read", "write", "connect"],
        help="Syscall tracepoints to enable (default: all)",
    )
    parser.add_argument("--no-dashboard", action="store_true", help="Disable dashboard, just collect events")
    parser.add_argument("--json-output", action="store_true", help="Output statistics as JSON each interval")
    parser.add_argument("--flame", type=str, metavar="OUTPUT.svg", help="Generate flame graph SVG file")
    parser.add_argument("-F", "--flame-interval", type=float, default=0, help="Regenerate flame graph every N seconds (default: only on exit)")
    parser.add_argument("--no-anomaly", action="store_true", help="Disable anomaly detection")
    parser.add_argument("--spike-threshold", type=float, default=3.0, help="Z-score threshold for spike detection (default: 3.0)")
    parser.add_argument("--flood-threshold", type=int, default=500, help="Events/sec threshold for flood detection (default: 500)")

    args = parser.parse_args()

    agg = Aggregator()
    loader = BPFLoader(tracepoints=args.tracepoints)
    flame_collector = FlameGraphCollector()
    flame_renderer = FlameGraphRenderer(title="eBPF SysMonitor - Syscall Flame Graph")
    anomaly = AnomalyDetector(
        spike_threshold=args.spike_threshold,
        flood_threshold=args.flood_threshold,
    )

    bpf_ref = [None]

    def _event_router(event):
        agg.ingest(event)
        if not args.no_anomaly:
            anomaly.ingest(event)
        if bpf_ref[0] is not None:
            flame_collector.build_stacks(event, bpf_ref[0])

    loader.register_callback(_event_router)

    print(f"Loading eBPF program from {loader.bpf_c_path} ...")
    loader.load()
    print("eBPF program loaded successfully. Tracepoints enabled:", ", ".join(args.tracepoints))
    print("Ring Buffer: 128MB | Stack trace: 16384 slots | Path: 512 bytes")
    print("Async dispatcher: queue=131072, batch=4096")

    if args.flame:
        print(f"Flame graph output: {args.flame}" + (f" (auto-refresh every {args.flame_interval}s)" if args.flame_interval > 0 else ""))
    if not args.no_anomaly:
        print(f"Anomaly detection: spike_z={args.spike_threshold}, flood={args.flood_threshold}/s")
    else:
        print("Anomaly detection: DISABLED")

    loader.start()
    bpf_ref[0] = loader.bpf_obj

    if not args.no_anomaly:
        anomaly.start()

    stop_event = threading.Event()
    alerts_buffer = []

    def _signal_handler(sig, frame):
        stop_event.set()
        loader.stop()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    last_flame_time = [time.time()]

    if args.json_output:
        import json

        while not stop_event.is_set():
            stop_event.wait(args.interval)
            agg.flush()
            s = agg.summary()
            ds = loader.dispatcher_stats
            kd = loader.get_kernel_drops()
            output = {
                "summary": s,
                "dispatcher": ds,
                "kernel_drops": kd,
                "anomaly": anomaly.stats,
                "alerts": [
                    {"timestamp": a.timestamp, "level": a.level, "category": a.category, "message": a.message, "details": a.details}
                    for a in anomaly.get_recent_alerts(10)
                ],
            }
            if args.mode in ("all", "file"):
                output["top_open_procs"] = [
                    {"pid": p.pid, "comm": p.comm, "opens": p.open_count, "unique_files": p.unique_files}
                    for p in agg.top_processes_by_open(args.top)
                ]
                output["top_files"] = [
                    {"filename": f.filename, "opens": f.open_count, "procs": f.unique_processes}
                    for f in agg.top_files_by_open(args.top)
                ]
            if args.mode in ("all", "io"):
                output["top_io_procs"] = [
                    {
                        "pid": p.pid,
                        "comm": p.comm,
                        "read_count": p.read_count,
                        "write_count": p.write_count,
                        "read_bytes": p.read_bytes,
                        "write_bytes": p.write_bytes,
                    }
                    for p in agg.top_processes_by_io(args.top, "total")
                ]
            if args.mode in ("all", "conn"):
                output["top_ips"] = [
                    {"ip": c.ip, "conns": c.conn_count, "procs": c.unique_processes}
                    for c in agg.top_ips_by_conn(args.top)
                ]
            sys.stdout.write(json.dumps(output) + "\n")
            sys.stdout.flush()
    elif args.no_dashboard:
        print("Collecting events... Press Ctrl+C to stop and show summary.")
        stop_event.wait()
    else:
        while not stop_event.is_set():
            agg.flush()
            render_dashboard(agg, loader, anomaly, args.mode, args.top, alerts_buffer)
            stop_event.wait(args.interval)

            if args.flame and args.flame_interval > 0:
                now = time.time()
                if now - last_flame_time[0] >= args.flame_interval:
                    flame_renderer.render(flame_collector.stack_data, flame_collector.total_samples, args.flame)
                    last_flame_time[0] = now

    agg.flush()
    if not args.no_anomaly:
        anomaly.stop()
    loader.stop()

    if args.flame:
        print(f"\nGenerating flame graph: {args.flame}")
        svg = flame_renderer.render(flame_collector.stack_data, flame_collector.total_samples, args.flame)
        print(f"Flame graph saved ({flame_collector.total_samples} stack samples)")

    s = agg.summary()
    ds = loader.dispatcher_stats
    kd = loader.get_kernel_drops()

    print("\n\nFinal Statistics:")
    print("=" * 80)
    print(f"Total events collected: {s['total_events']}")
    print(f"  OPEN:    {s['open_events']}")
    print(f"  READ:    {s['read_events']}")
    print(f"  WRITE:   {s['write_events']}")
    print(f"  CONNECT: {s['connect_events']}")
    print(f"Collection duration: {s['elapsed_sec']}s")
    print(f"Average rate: {s['events_per_sec']} events/s")
    print()
    print("Data Integrity Report:")
    print(f"  Kernel ringbuf drops:  {sum(v['total'] for v in kd.values())}")
    print(f"  Userspace queue drops: {ds['total_dropped_queue']}")
    print(f"  Queue full events:     {ds['queue_full_count']}")
    print(f"  Events enqueued:       {ds['total_enqueued']}")
    print(f"  Events dispatched:     {ds['total_dispatched']}")
    loss_pct = (ds['total_dropped_queue'] / max(ds['total_enqueued'], 1)) * 100
    print(f"  User-space loss rate:   {loss_pct:.4f}%")

    for evt_name, info in kd.items():
        if info["total"] > 0:
            print(f"  Kernel {evt_name} drops: {info['total']}")

    if not args.no_anomaly:
        all_alerts = anomaly.get_recent_alerts(100)
        if all_alerts:
            print(f"\nAnomaly Detection Summary ({len(all_alerts)} alerts):")
            critical = sum(1 for a in all_alerts if a.level == LEVEL_CRITICAL)
            warnings = sum(1 for a in all_alerts if a.level == LEVEL_WARNING)
            print(f"  \U0001f6a8 {critical} CRITICAL  \u26a0 {warnings} WARNING")
            for alert in all_alerts[-10:]:
                ts = time.strftime("%H:%M:%S", time.localtime(alert.timestamp))
                print(f"  {alert.icon} [{ts}] {alert.level}: {alert.message}")
        else:
            print("\nAnomaly Detection: No anomalies detected")

    if args.flame:
        print(f"\nFlame graph: {args.flame} ({flame_collector.total_samples} samples)")


if __name__ == "__main__":
    main()
