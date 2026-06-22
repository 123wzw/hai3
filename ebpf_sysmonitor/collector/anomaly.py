import time
import threading
from collections import defaultdict, deque
from dataclasses import dataclass

from .bpf_loader import EVT_OPEN, EVT_READ, EVT_WRITE, EVT_CONNECT

LEVEL_INFO = "INFO"
LEVEL_WARNING = "WARNING"
LEVEL_CRITICAL = "CRITICAL"

CATEGORY_SPIKE = "spike"
CATEGORY_FLOOD = "flood"
CATEGORY_ANOMALY = "anomaly"


@dataclass
class Alert:
    timestamp: float
    level: str
    category: str
    message: str
    details: dict

    @property
    def icon(self):
        if self.level == LEVEL_CRITICAL:
            return "\U0001f6a8"
        elif self.level == LEVEL_WARNING:
            return "\u26a0\ufe0f"
        return "\u2139\ufe0f"


class RateTracker:
    def __init__(self, window_sec=60, bucket_sec=1):
        self._window_sec = window_sec
        self._bucket_sec = bucket_sec
        self._num_buckets = window_sec // bucket_sec
        self._buckets: dict[str, deque] = defaultdict(lambda: deque(maxlen=self._num_buckets))
        self._current: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        self._last_bucket_time = time.time()

    def record(self, key, count=1):
        now = time.time()
        self._rotate(now)
        self._current[key][int(now)] += count

    def _rotate(self, now):
        current_bucket = int(now / self._bucket_sec)
        last_bucket = int(self._last_bucket_time / self._bucket_sec)
        if current_bucket != last_bucket:
            for key in list(self._current.keys()):
                total = sum(self._current[key].values())
                self._buckets[key].append(total)
                self._current[key].clear()
            self._last_bucket_time = now

    def get_rate(self, key, duration_sec=None):
        if duration_sec is None:
            duration_sec = self._window_sec
        self._rotate(time.time())
        buckets = self._buckets[key]
        if not buckets:
            recent = sum(self._current[key].values())
            elapsed = max(time.time() - self._last_bucket_time, 0.001)
            return recent / elapsed
        n = min(len(buckets), duration_sec // self._bucket_sec)
        if n == 0:
            return 0.0
        recent = list(buckets)[-n:]
        return sum(recent) / (n * self._bucket_sec)

    def get_baseline(self, key):
        buckets = self._buckets[key]
        if len(buckets) < 5:
            return None, None
        values = list(buckets)
        n = len(values)
        sorted_vals = sorted(values)
        mean = sum(values) / n
        variance = sum((v - mean) ** 2 for v in values) / n
        std = variance ** 0.5
        return mean, std


class AnomalyDetector:
    def __init__(
        self,
        spike_threshold=3.0,
        flood_threshold_per_sec=500,
        learning_period_sec=30,
        check_interval_sec=1.0,
        alert_cooldown_sec=10,
    ):
        self._spike_threshold = spike_threshold
        self._flood_threshold = flood_threshold_per_sec
        self._learning_period_sec = learning_period_sec
        self._check_interval_sec = check_interval_sec
        self._alert_cooldown_sec = alert_cooldown_sec

        self._rate_tracker = RateTracker(window_sec=120, bucket_sec=1)
        self._process_rate_tracker = RateTracker(window_sec=60, bucket_sec=1)

        self._alerts: list[Alert] = []
        self._alert_lock = threading.Lock()
        self._last_alert_time: dict[str, float] = {}

        self._evt_counts: dict[int, int] = defaultdict(int)
        self._process_evt_counts: dict[tuple[int, str, int], int] = defaultdict(int)
        self._check_thread = None
        self._running = False
        self._start_time = time.time()
        self._last_check_time = time.time()

        self._on_alert_callbacks = []

    def ingest(self, event):
        evt_key = f"evt_{event.evt_type}"
        self._rate_tracker.record(evt_key)
        self._evt_counts[event.evt_type] += 1

        proc_key = f"proc_{event.pid}_{event.comm}_{event.evt_type}"
        self._process_rate_tracker.record(proc_key)
        self._process_evt_counts[(event.pid, event.comm, event.evt_type)] += 1

    def register_alert_callback(self, callback):
        self._on_alert_callbacks.append(callback)

    def start(self):
        self._running = True
        self._check_thread = threading.Thread(target=self._check_loop, daemon=True)
        self._check_thread.start()

    def stop(self):
        self._running = False
        if self._check_thread:
            self._check_thread.join(timeout=3)

    def _check_loop(self):
        while self._running:
            time.sleep(self._check_interval_sec)
            self._run_checks()

    def _run_checks(self):
        now = time.time()
        elapsed = now - self._start_time
        if elapsed < self._learning_period_sec:
            return

        evt_names = {EVT_OPEN: "open", EVT_READ: "read", EVT_WRITE: "write", EVT_CONNECT: "connect"}

        for evt_type, evt_name in evt_names.items():
            key = f"evt_{evt_type}"
            current_rate = self._rate_tracker.get_rate(key, duration_sec=5)
            mean, std = self._rate_tracker.get_baseline(key)

            if mean is not None and std is not None and std > 0:
                z_score = (current_rate - mean) / std
                if z_score >= self._spike_threshold:
                    self._emit_alert(
                        LEVEL_WARNING if z_score < self._spike_threshold * 2 else LEVEL_CRITICAL,
                        CATEGORY_SPIKE,
                        f"sys_{evt_name} spike detected: {current_rate:.0f}/s "
                        f"(baseline: {mean:.0f}\u00b1{std:.0f}/s, z-score: {z_score:.1f})",
                        {
                            "syscall": evt_name,
                            "current_rate": round(current_rate, 1),
                            "baseline_mean": round(mean, 1),
                            "baseline_std": round(std, 1),
                            "z_score": round(z_score, 1),
                            "suggestion": "Possible attack or program anomaly" if evt_type in (EVT_OPEN, EVT_CONNECT) else "High I/O pressure",
                        },
                    )

            if current_rate > self._flood_threshold:
                self._emit_alert(
                    LEVEL_CRITICAL,
                    CATEGORY_FLOOD,
                    f"sys_{evt_name} flood: {current_rate:.0f}/s exceeds {self._flood_threshold}/s threshold",
                    {
                        "syscall": evt_name,
                        "current_rate": round(current_rate, 1),
                        "threshold": self._flood_threshold,
                        "suggestion": "Possible fork bomb, DoS attack, or runaway process",
                    },
                )

        self._check_process_anomalies(evt_names)
        self._last_check_time = now

    def _check_process_anomalies(self, evt_names):
        open_procs = defaultdict(int)
        for (pid, comm, evt_type), count in self._process_evt_counts.items():
            if evt_type == EVT_OPEN:
                open_procs[(pid, comm)] += count

        for (pid, comm), total in sorted(open_procs.items(), key=lambda x: -x[1])[:5]:
            key = f"proc_{pid}_{comm}_{EVT_OPEN}"
            rate = self._process_rate_tracker.get_rate(key, duration_sec=5)
            if rate > 100:
                self._emit_alert(
                    LEVEL_WARNING,
                    CATEGORY_ANOMALY,
                    f"Process [{comm}] (PID {pid}) opening files at {rate:.0f}/s - possible file scanner or attack",
                    {
                        "pid": pid,
                        "comm": comm,
                        "open_rate": round(rate, 1),
                        "total_opens": total,
                        "suggestion": "Check if this process is expected to access many files",
                    },
                )

        conn_procs = defaultdict(int)
        for (pid, comm, evt_type), count in self._process_evt_counts.items():
            if evt_type == EVT_CONNECT:
                conn_procs[(pid, comm)] += count

        for (pid, comm), total in sorted(conn_procs.items(), key=lambda x: -x[1])[:5]:
            key = f"proc_{pid}_{comm}_{EVT_CONNECT}"
            rate = self._process_rate_tracker.get_rate(key, duration_sec=5)
            if rate > 50:
                self._emit_alert(
                    LEVEL_CRITICAL,
                    CATEGORY_ANOMALY,
                    f"Process [{comm}] (PID {pid}) connecting at {rate:.0f}/s - possible C2 beacon or DDoS",
                    {
                        "pid": pid,
                        "comm": comm,
                        "connect_rate": round(rate, 1),
                        "total_connects": total,
                        "suggestion": "Possible C2 communication or DDoS participation - investigate immediately",
                    },
                )

    def _emit_alert(self, level, category, message, details):
        now = time.time()
        cooldown_key = f"{category}:{details.get('syscall', '')}:{details.get('pid', '')}"
        last = self._last_alert_time.get(cooldown_key, 0)
        if now - last < self._alert_cooldown_sec:
            return

        alert = Alert(timestamp=now, level=level, category=category, message=message, details=details)

        with self._alert_lock:
            self._alerts.append(alert)
            self._last_alert_time[cooldown_key] = now
            if len(self._alerts) > 500:
                self._alerts = self._alerts[-200:]

        for cb in self._on_alert_callbacks:
            try:
                cb(alert)
            except Exception:
                pass

    def get_recent_alerts(self, n=20):
        with self._alert_lock:
            return list(self._alerts[-n:])

    def get_unread_alerts(self):
        with self._alert_lock:
            alerts = list(self._alerts)
            self._alerts.clear()
            return alerts

    @property
    def is_learning(self):
        return (time.time() - self._start_time) < self._learning_period_sec

    @property
    def stats(self):
        return {
            "learning": self.is_learning,
            "learning_remaining_sec": max(0, self._learning_period_sec - (time.time() - self._start_time)),
            "total_alerts": len(self._alerts),
            "spike_threshold": self._spike_threshold,
            "flood_threshold": self._flood_threshold,
        }
