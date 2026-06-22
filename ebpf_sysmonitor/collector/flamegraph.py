import threading
from collections import defaultdict
from html import escape

EVT_NAMES = {1: "open", 2: "read", 3: "write", 4: "connect"}

FLAME_COLORS = [
    "#ff6633", "#ff7733", "#ff8833", "#ff9933", "#ffaa33",
    "#ffbb33", "#ffcc33", "#ffdd33", "#ffee33", "#ffff33",
    "#eeff33", "#ddff33", "#ccff33", "#bbff33", "#aaff33",
]


class FlameGraphCollector:
    def __init__(self):
        self._lock = threading.Lock()
        self._stack_counts: dict[str, int] = defaultdict(int)
        self._total_samples = 0

    def ingest(self, event):
        stack_str = event.payload.get("_stack_str")
        if stack_str is None:
            return
        with self._lock:
            self._stack_counts[stack_str] += 1
            self._total_samples += 1

    def build_stacks(self, event, bpf_obj):
        stack_id = event.payload.get("stack_id", -1)
        if stack_id is None or stack_id < 0:
            return
        try:
            stack = list(bpf_obj["stack_traces"].walk(stack_id))
        except Exception:
            return

        frames = []
        for addr in reversed(stack):
            try:
                sym = bpf_obj.ksym(addr, show_module=True).decode("utf-8", errors="replace")
            except Exception:
                sym = bpf_obj.ksym(addr, show_module=True)
                if isinstance(sym, bytes):
                    sym = sym.decode("utf-8", errors="replace")
            frames.append(sym)

        evt_name = EVT_NAMES.get(event.evt_type, "unknown")
        frames.append(f"[{event.comm}] sys_{evt_name}")
        stack_str = ";".join(frames)
        event.payload["_stack_str"] = stack_str
        self.ingest(event)

    @property
    def stack_data(self):
        with self._lock:
            return dict(self._stack_counts)

    @property
    def total_samples(self):
        with self._lock:
            return self._total_samples

    def reset(self):
        with self._lock:
            self._stack_counts.clear()
            self._total_samples = 0


class FlameGraphRenderer:
    def __init__(self, title="eBPF SysMonitor Flame Graph", width=1200, row_height=16, font_size=11, min_width_px=0.5):
        self.title = title
        self.width = width
        self.row_height = row_height
        self.font_size = font_size
        self.min_width_px = min_width_px

    def render(self, stack_data, total_samples, output_path=None):
        if not stack_data:
            svg = self._empty_svg()
            if output_path:
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(svg)
            return svg

        tree = self._build_tree(stack_data)
        max_depth = self._max_depth(tree)
        height = (max_depth + 3) * self.row_height + 60

        rects = []
        self._render_node(tree, 0, 0, self.width, rects)

        svg_parts = [self._svg_header(self.width, height, total_samples)]
        svg_parts.append(f'<g transform="translate(0,{60})">')
        for x, y, w, name, samples, pct in rects:
            if w < self.min_width_px:
                continue
            color = FLAME_COLORS[hash(name) % len(FLAME_COLORS)]
            tooltip = escape(f"{name} ({samples} samples, {pct:.1f}%)")
            display_name = escape(name)
            svg_parts.append(
                f'<g class="flame">'
                f'<title>{tooltip}</title>'
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{self.row_height - 1}" '
                f'fill="{color}" rx="1" ry="1"/>'
                f'<text x="{x + 2:.1f}" y="{y + self.font_size:.1f}" '
                f'font-size="{self.font_size}" font-family="monospace" fill="#000">'
                f'{display_name if w > 40 else ""}</text>'
                f"</g>"
            )
        svg_parts.append("</g>")
        svg_parts.append(self._svg_footer())
        svg = "\n".join(svg_parts)

        if output_path:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(svg)
        return svg

    def _build_tree(self, stack_data):
        root = {"name": "root", "value": 0, "children": {}}
        for stack_str, count in stack_data.items():
            frames = stack_str.split(";")
            node = root
            for frame in frames:
                if frame not in node["children"]:
                    node["children"][frame] = {"name": frame, "value": 0, "children": {}}
                node = node["children"][frame]
            node["value"] += count
            root["value"] += count
        return root

    def _max_depth(self, node, depth=0):
        if not node["children"]:
            return depth
        return max(self._max_depth(c, depth + 1) for c in node["children"].values())

    def _render_node(self, node, x, y, total_width, rects):
        total = node["value"]
        if total == 0:
            return
        pct = (total / max(self._total_for_root(node), 1)) * 100

        if node["name"] != "root":
            rects.append((x, y, total_width, node["name"], total, pct))

        child_y = y + self.row_height
        child_x = x
        for child in sorted(node["children"].values(), key=lambda c: -c["value"]):
            child_width = (child["value"] / total) * total_width
            self._render_node(child, child_x, child_y, child_width, rects)
            child_x += child_width

    def _total_for_root(self, node):
        while True:
            if not node.get("_parent"):
                return node["value"]
            node = node["_parent"]
        return node["value"]

    def _svg_header(self, width, height, total_samples):
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<style>
  .flame rect {{ stroke: #333; stroke-width: 0.5; cursor: pointer; }}
  .flame:hover rect {{ stroke: #000; stroke-width: 1.5; filter: brightness(1.2); }}
  .flame text {{ pointer-events: none; }}
  .title {{ font: bold 18px sans-serif; fill: #333; }}
  .subtitle {{ font: 12px sans-serif; fill: #666; }}
</style>
<rect width="100%" height="100%" fill="#f8f8f8"/>
<text x="{width // 2}" y="24" text-anchor="middle" class="title">{escape(self.title)}</text>
<text x="{width // 2}" y="44" text-anchor="middle" class="subtitle">Total: {total_samples} samples</text>"""

    def _svg_footer(self):
        return "</svg>"

    def _empty_svg(self):
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="100" viewBox="0 0 {self.width} 100">
<rect width="100%" height="100%" fill="#f8f8f8"/>
<text x="{self.width // 2}" y="50" text-anchor="middle" font-size="16" fill="#999">No stack data collected yet</text>
</svg>"""
