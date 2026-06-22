import ctypes
import logging
import os
import queue
import struct
import socket
import threading
import time
from pathlib import Path

from bcc import BPF

EVT_OPEN = 1
EVT_READ = 2
EVT_WRITE = 3
EVT_CONNECT = 4

BPF_C_PATH = Path(__file__).resolve().parent.parent / "bpf" / "syscall_trace.c"

logger = logging.getLogger("ebpf_sysmonitor.loader")

FNAME_LEN = 512
COMM_LEN = 16


class OpenData(ctypes.Structure):
    _fields_ = [("filename", ctypes.c_char * FNAME_LEN)]


class IOData(ctypes.Structure):
    _fields_ = [("fd", ctypes.c_uint32), ("bytes", ctypes.c_uint64)]


class ConnectData(ctypes.Structure):
    _fields_ = [
        ("daddr", ctypes.c_uint32),
        ("dport", ctypes.c_uint16),
        ("family", ctypes.c_uint16),
    ]


class EventUnion(ctypes.Union):
    _fields_ = [("open_data", OpenData), ("io_data", IOData), ("connect_data", ConnectData)]


class Event(ctypes.Structure):
    _fields_ = [
        ("evt_type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("tid", ctypes.c_uint32),
        ("ts_ns", ctypes.c_uint64),
        ("comm", ctypes.c_char * COMM_LEN),
        ("ret", ctypes.c_int32),
        ("stack_id", ctypes.c_int32),
        ("data", EventUnion),
    ]


class SyscallEvent:
    __slots__ = ("evt_type", "pid", "tid", "ts_ns", "comm", "ret", "stack_id", "payload")

    def __init__(self, evt_type, pid, tid, ts_ns, comm, ret, stack_id, payload):
        self.evt_type = evt_type
        self.pid = pid
        self.tid = tid
        self.ts_ns = ts_ns
        self.comm = comm
        self.ret = ret
        self.stack_id = stack_id
        self.payload = payload

    @property
    def type_name(self):
        return {EVT_OPEN: "OPEN", EVT_READ: "READ", EVT_WRITE: "WRITE", EVT_CONNECT: "CONNECT"}.get(
            self.evt_type, "UNKNOWN"
        )


def _u32_to_ip(u32):
    return socket.inet_ntoa(struct.pack("<I", u32))


def _parse_event(cpu, data, size):
    raw = ctypes.cast(data, ctypes.POINTER(Event)).contents
    evt_type = raw.evt_type
    pid = raw.pid
    tid = raw.tid
    ts_ns = raw.ts_ns
    comm = raw.comm.decode("utf-8", errors="replace").rstrip("\x00")
    ret = raw.ret
    stack_id = raw.stack_id

    payload = {"stack_id": stack_id}
    if evt_type == EVT_OPEN:
        fname = raw.data.open_data.filename.decode("utf-8", errors="replace").rstrip("\x00")
        payload["filename"] = fname
        payload["fd"] = ret
    elif evt_type in (EVT_READ, EVT_WRITE):
        payload["fd"] = raw.data.io_data.fd
        payload["bytes"] = raw.data.io_data.bytes
    elif evt_type == EVT_CONNECT:
        daddr = raw.data.connect_data.daddr
        dport = raw.data.connect_data.dport
        family = raw.data.connect_data.family
        ip_str = _u32_to_ip(daddr) if daddr != 0 else "0.0.0.0"
        payload["daddr"] = ip_str
        payload["dport"] = dport
        payload["family"] = family
        payload["raw_daddr"] = daddr

    return SyscallEvent(evt_type, pid, tid, ts_ns, comm, ret, stack_id, payload)


class EventDispatcher:
    def __init__(self, queue_size=131072, batch_size=4096, batch_timeout=0.05):
        self._queue = queue.Queue(maxsize=queue_size)
        self._callbacks = []
        self._consumer_thread = None
        self._running = False
        self._batch_size = batch_size
        self._batch_timeout = batch_timeout
        self._stats_lock = threading.Lock()
        self._total_enqueued = 0
        self._total_dropped_queue = 0
        self._total_dispatched = 0
        self._queue_full_count = 0

    def enqueue(self, event):
        try:
            self._queue.put_nowait(event)
            with self._stats_lock:
                self._total_enqueued += 1
        except queue.Full:
            with self._stats_lock:
                self._total_dropped_queue += 1
                self._queue_full_count += 1

    def register_callback(self, callback):
        self._callbacks.append(callback)

    def start(self):
        self._running = True
        self._consumer_thread = threading.Thread(target=self._consume_loop, daemon=True)
        self._consumer_thread.start()

    def stop(self):
        self._running = False
        if self._consumer_thread:
            self._consumer_thread.join(timeout=5)

    def _consume_loop(self):
        batch = []
        while self._running or not self._queue.empty():
            try:
                event = self._queue.get(timeout=self._batch_timeout)
                batch.append(event)
            except queue.Empty:
                pass

            if len(batch) >= self._batch_size or (batch and self._queue.empty()):
                self._dispatch_batch(batch)
                batch = []

        if batch:
            self._dispatch_batch(batch)

    def _dispatch_batch(self, batch):
        with self._stats_lock:
            self._total_dispatched += len(batch)

        for event in batch:
            for cb in self._callbacks:
                try:
                    cb(event)
                except Exception as e:
                    logger.warning("Callback error: %s", e)

    @property
    def stats(self):
        with self._stats_lock:
            return {
                "total_enqueued": self._total_enqueued,
                "total_dropped_queue": self._total_dropped_queue,
                "total_dispatched": self._total_dispatched,
                "queue_full_count": self._queue_full_count,
                "queue_size": self._queue.qsize(),
                "queue_capacity": self._queue.maxsize,
            }


class BPFLoader:
    def __init__(self, bpf_c_path=None, tracepoints=None, poll_timeout_ms=10):
        self.bpf_c_path = bpf_c_path or BPF_C_PATH
        self.tracepoints = tracepoints or ["openat", "read", "write", "connect"]
        self.poll_timeout_ms = poll_timeout_ms
        self.bpf = None
        self._running = False
        self._poll_thread = None
        self._dispatcher = EventDispatcher()
        self._kernel_drop_lock = threading.Lock()
        self._last_drop_counts = [0, 0, 0, 0]

    def load(self):
        if not os.path.exists(self.bpf_c_path):
            raise FileNotFoundError(f"BPF C source not found: {self.bpf_c_path}")

        with open(self.bpf_c_path, "r") as f:
            bpf_text = f.read()

        if "openat" not in self.tracepoints:
            bpf_text = _disable_tracepoint(bpf_text, "openat")
        if "read" not in self.tracepoints:
            bpf_text = _disable_tracepoint(bpf_text, "read")
        if "write" not in self.tracepoints:
            bpf_text = _disable_tracepoint(bpf_text, "write")
        if "connect" not in self.tracepoints:
            bpf_text = _disable_tracepoint(bpf_text, "connect")

        self.bpf = BPF(text=bpf_text, cflags=[])

        dispatcher = self._dispatcher

        def _ringbuf_cb(cpu, data, size):
            event = _parse_event(cpu, data, size)
            dispatcher.enqueue(event)

        self.bpf["events"].open_ring_buffer(_ringbuf_cb)

    def register_callback(self, callback):
        self._dispatcher.register_callback(callback)

    def start(self):
        if self.bpf is None:
            raise RuntimeError("BPF program not loaded. Call load() first.")

        self._running = True
        self._dispatcher.start()

        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()

    def _poll_loop(self):
        try:
            while self._running:
                self.bpf.ring_buffer_poll(timeout=self.poll_timeout_ms)
        except KeyboardInterrupt:
            pass
        finally:
            self._running = False

    def stop(self):
        self._running = False
        self._dispatcher.stop()
        if self._poll_thread:
            self._poll_thread.join(timeout=5)

    def get_kernel_drops(self):
        if self.bpf is None:
            return {}

        drop_info = {}
        evt_names = {0: "open", 1: "read", 2: "write", 3: "connect"}
        with self._kernel_drop_lock:
            for idx in range(4):
                try:
                    val = self.bpf["drop_cnt"][idx]
                    current = val.value
                    delta = current - self._last_drop_counts[idx]
                    self._last_drop_counts[idx] = current
                    drop_info[evt_names[idx]] = {"total": current, "delta": delta}
                except Exception:
                    drop_info[evt_names[idx]] = {"total": 0, "delta": 0}

        return drop_info

    @property
    def running(self):
        return self._running

    @property
    def dispatcher_stats(self):
        return self._dispatcher.stats

    @property
    def bpf_obj(self):
        return self.bpf


def _disable_tracepoint(text, name):
    return text
