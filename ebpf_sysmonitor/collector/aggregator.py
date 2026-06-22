import time
import threading
from collections import defaultdict
from dataclasses import dataclass, field

from .bpf_loader import EVT_OPEN, EVT_READ, EVT_WRITE, EVT_CONNECT


@dataclass
class ProcessOpenStat:
    pid: int
    comm: str
    open_count: int = 0
    files: dict = field(default_factory=lambda: defaultdict(int))

    @property
    def unique_files(self):
        return len(self.files)


@dataclass
class ProcessIOStat:
    pid: int
    comm: str
    read_count: int = 0
    write_count: int = 0
    read_bytes: int = 0
    write_bytes: int = 0


@dataclass
class IPConnStat:
    ip: str
    conn_count: int = 0
    processes: dict = field(default_factory=lambda: defaultdict(int))

    @property
    def unique_processes(self):
        return len(self.processes)


@dataclass
class FileOpenStat:
    filename: str
    open_count: int = 0
    processes: dict = field(default_factory=lambda: defaultdict(int))

    @property
    def unique_processes(self):
        return len(self.processes)


class Aggregator:
    def __init__(self):
        self._lock = threading.Lock()
        self._proc_open: dict[tuple[int, str], ProcessOpenStat] = {}
        self._file_open: dict[str, FileOpenStat] = {}
        self._proc_io: dict[tuple[int, str], ProcessIOStat] = {}
        self._ip_conn: dict[str, IPConnStat] = {}
        self._total_events = 0
        self._start_time = time.time()
        self._evt_counts: dict[int, int] = defaultdict(int)
        self._pending: list = []
        self._pending_lock = threading.Lock()
        self._batch_size = 512

    def ingest(self, event):
        should_flush = False
        with self._pending_lock:
            self._pending.append(event)
            if len(self._pending) >= self._batch_size:
                batch = self._pending
                self._pending = []
                should_flush = True

        if should_flush:
            self._process_batch(batch)

    def ingest_batch(self, events):
        with self._lock:
            for event in events:
                self._total_events += 1
                self._evt_counts[event.evt_type] += 1
                if event.evt_type == EVT_OPEN:
                    self._ingest_open(event)
                elif event.evt_type in (EVT_READ, EVT_WRITE):
                    self._ingest_io(event)
                elif event.evt_type == EVT_CONNECT:
                    self._ingest_connect(event)

    def flush(self):
        with self._pending_lock:
            batch = self._pending
            self._pending = []

        if batch:
            self._process_batch(batch)

    def _process_batch(self, batch):
        with self._lock:
            for event in batch:
                self._total_events += 1
                self._evt_counts[event.evt_type] += 1
                if event.evt_type == EVT_OPEN:
                    self._ingest_open(event)
                elif event.evt_type in (EVT_READ, EVT_WRITE):
                    self._ingest_io(event)
                elif event.evt_type == EVT_CONNECT:
                    self._ingest_connect(event)

    def _ingest_open(self, event):
        key = (event.pid, event.comm)
        if key not in self._proc_open:
            self._proc_open[key] = ProcessOpenStat(pid=event.pid, comm=event.comm)
        stat = self._proc_open[key]
        stat.open_count += 1
        fname = event.payload.get("filename", "<unknown>")
        stat.files[fname] += 1

        if fname not in self._file_open:
            self._file_open[fname] = FileOpenStat(filename=fname)
        self._file_open[fname].open_count += 1
        self._file_open[fname].processes[event.comm] += 1

    def _ingest_io(self, event):
        key = (event.pid, event.comm)
        if key not in self._proc_io:
            self._proc_io[key] = ProcessIOStat(pid=event.pid, comm=event.comm)
        stat = self._proc_io[key]
        nbytes = event.payload.get("bytes", 0)

        if event.evt_type == EVT_READ:
            stat.read_count += 1
            stat.read_bytes += nbytes
        else:
            stat.write_count += 1
            stat.write_bytes += nbytes

    def _ingest_connect(self, event):
        ip = event.payload.get("daddr", "0.0.0.0")
        if ip not in self._ip_conn:
            self._ip_conn[ip] = IPConnStat(ip=ip)
        self._ip_conn[ip].conn_count += 1
        self._ip_conn[ip].processes[event.comm] += 1

    def top_processes_by_open(self, n=10):
        with self._lock:
            sorted_items = sorted(self._proc_open.values(), key=lambda s: s.open_count, reverse=True)
            return sorted_items[:n]

    def top_files_by_open(self, n=10):
        with self._lock:
            sorted_items = sorted(self._file_open.values(), key=lambda s: s.open_count, reverse=True)
            return sorted_items[:n]

    def top_processes_by_io(self, n=10, mode="total"):
        with self._lock:
            if mode == "read":
                key = lambda s: s.read_bytes
            elif mode == "write":
                key = lambda s: s.write_bytes
            else:
                key = lambda s: s.read_bytes + s.write_bytes
            sorted_items = sorted(self._proc_io.values(), key=key, reverse=True)
            return sorted_items[:n]

    def top_ips_by_conn(self, n=10):
        with self._lock:
            sorted_items = sorted(self._ip_conn.values(), key=lambda s: s.conn_count, reverse=True)
            return sorted_items[:n]

    def summary(self):
        with self._lock:
            elapsed = time.time() - self._start_time
            rate = self._total_events / elapsed if elapsed > 0 else 0
            return {
                "total_events": self._total_events,
                "elapsed_sec": round(elapsed, 1),
                "events_per_sec": round(rate, 1),
                "open_events": self._evt_counts.get(EVT_OPEN, 0),
                "read_events": self._evt_counts.get(EVT_READ, 0),
                "write_events": self._evt_counts.get(EVT_WRITE, 0),
                "connect_events": self._evt_counts.get(EVT_CONNECT, 0),
                "unique_processes_open": len(self._proc_open),
                "unique_files": len(self._file_open),
                "unique_ips": len(self._ip_conn),
                "pending_batch": len(self._pending),
            }

    def reset(self):
        with self._lock:
            self._proc_open.clear()
            self._file_open.clear()
            self._proc_io.clear()
            self._ip_conn.clear()
            self._total_events = 0
            self._start_time = time.time()
            self._evt_counts.clear()
        with self._pending_lock:
            self._pending.clear()
