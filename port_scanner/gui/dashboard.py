"""Tkinter cybersecurity dashboard for scanning TCP ports."""

from __future__ import annotations

from datetime import datetime
import logging
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from scanner.port_scanner import (
    PortScanner,
    ScanResult,
    export_to_csv,
    export_to_txt,
    validate_port_range,
)


BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "reports"
LOG_FILE = BASE_DIR / "scanner.log"


def configure_logging() -> None:
    """Configure file and console logging for the application."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


class PortScannerDashboard:
    """Main Tkinter dashboard."""

    def __init__(self) -> None:
        configure_logging()
        REPORTS_DIR.mkdir(exist_ok=True)

        self.root = tk.Tk()
        self.root.title("Port Scanner & Vulnerability Checker")
        self.root.geometry("1120x720")
        self.root.minsize(940, 620)

        self.scanner = PortScanner(timeout=0.8, max_threads=120)
        self.event_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self.scan_thread: threading.Thread | None = None
        self.current_results: list[ScanResult] = []
        self.target_value = tk.StringVar(value="127.0.0.1")
        self.start_port_value = tk.StringVar(value="1")
        self.end_port_value = tk.StringVar(value="1024")
        self.status_value = tk.StringVar(value="Ready")
        self.progress_value = tk.DoubleVar(value=0)

        self._build_style()
        self._build_layout()
        self.root.after(100, self._process_events)

    def run(self) -> None:
        """Run the Tkinter event loop."""
        self.root.mainloop()

    def _build_style(self) -> None:
        self.root.configure(bg="#101820")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#101820")
        style.configure("Panel.TFrame", background="#172430")
        style.configure("TLabel", background="#101820", foreground="#e8eef2", font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background="#101820", foreground="#9fb2bf", font=("Segoe UI", 9))
        style.configure("Title.TLabel", background="#101820", foreground="#f2f6f8", font=("Segoe UI Semibold", 20))
        style.configure("Panel.TLabel", background="#172430", foreground="#e8eef2", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI Semibold", 10), padding=(12, 8))
        style.configure("Accent.TButton", background="#24b47e", foreground="#06110d")
        style.map("Accent.TButton", background=[("active", "#2bd995"), ("disabled", "#3d6959")])
        style.configure("Danger.TButton", background="#e65f5c", foreground="#160505")
        style.map("Danger.TButton", background=[("active", "#ff7b78"), ("disabled", "#6f4544")])
        style.configure("Treeview", background="#0f171f", foreground="#e8eef2", fieldbackground="#0f171f", rowheight=30)
        style.configure("Treeview.Heading", background="#223242", foreground="#f2f6f8", font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", "#2364aa")])
        style.configure("Horizontal.TProgressbar", background="#24b47e", troughcolor="#223242", bordercolor="#223242")

    def _build_layout(self) -> None:
        header = ttk.Frame(self.root, padding=(24, 18, 24, 10))
        header.pack(fill=tk.X)
        ttk.Label(header, text="Port Scanner & Vulnerability Checker", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(
            header,
            text="Defensive TCP port visibility, banner collection, and basic hardening hints.",
            style="Muted.TLabel",
        ).pack(anchor=tk.W, pady=(4, 0))

        controls = ttk.Frame(self.root, style="Panel.TFrame", padding=16)
        controls.pack(fill=tk.X, padx=24, pady=(8, 14))
        controls.columnconfigure(1, weight=2)
        controls.columnconfigure(3, weight=1)
        controls.columnconfigure(5, weight=1)

        ttk.Label(controls, text="Target", style="Panel.TLabel").grid(row=0, column=0, sticky=tk.W, padx=(0, 8))
        ttk.Entry(controls, textvariable=self.target_value, font=("Segoe UI", 10)).grid(row=0, column=1, sticky=tk.EW, padx=(0, 16))

        ttk.Label(controls, text="Start Port", style="Panel.TLabel").grid(row=0, column=2, sticky=tk.W, padx=(0, 8))
        ttk.Entry(controls, textvariable=self.start_port_value, width=10, font=("Segoe UI", 10)).grid(row=0, column=3, sticky=tk.EW, padx=(0, 16))

        ttk.Label(controls, text="End Port", style="Panel.TLabel").grid(row=0, column=4, sticky=tk.W, padx=(0, 8))
        ttk.Entry(controls, textvariable=self.end_port_value, width=10, font=("Segoe UI", 10)).grid(row=0, column=5, sticky=tk.EW)

        actions = ttk.Frame(controls, style="Panel.TFrame")
        actions.grid(row=1, column=0, columnspan=6, sticky=tk.EW, pady=(14, 0))
        self.scan_button = ttk.Button(actions, text="Start Scan", style="Accent.TButton", command=self.start_scan)
        self.scan_button.pack(side=tk.LEFT)
        self.stop_button = ttk.Button(actions, text="Stop", style="Danger.TButton", command=self.stop_scan, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=(10, 0))
        self.export_button = ttk.Button(actions, text="Export Report", command=self.export_report, state=tk.DISABLED)
        self.export_button.pack(side=tk.LEFT, padx=(10, 0))
        ttk.Label(actions, textvariable=self.status_value, style="Panel.TLabel").pack(side=tk.RIGHT)

        progress_frame = ttk.Frame(self.root, padding=(24, 0, 24, 8))
        progress_frame.pack(fill=tk.X)
        self.progress = ttk.Progressbar(progress_frame, variable=self.progress_value, maximum=100)
        self.progress.pack(fill=tk.X)

        table_frame = ttk.Frame(self.root, padding=(24, 6, 24, 18))
        table_frame.pack(fill=tk.BOTH, expand=True)
        columns = ("port", "service", "status", "banner", "hints")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        self.tree.heading("port", text="Port")
        self.tree.heading("service", text="Service")
        self.tree.heading("status", text="Status")
        self.tree.heading("banner", text="Banner Info")
        self.tree.heading("hints", text="Vulnerability Hints")
        self.tree.column("port", width=80, anchor=tk.CENTER, stretch=False)
        self.tree.column("service", width=120, stretch=False)
        self.tree.column("status", width=100, anchor=tk.CENTER, stretch=False)
        self.tree.column("banner", width=360)
        self.tree.column("hints", width=420)
        self.tree.tag_configure("open", foreground="#6ee7b7")
        self.tree.tag_configure("closed", foreground="#9fb2bf")

        y_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.tree.grid(row=0, column=0, sticky=tk.NSEW)
        y_scroll.grid(row=0, column=1, sticky=tk.NS)
        x_scroll.grid(row=1, column=0, sticky=tk.EW)
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

    def start_scan(self) -> None:
        """Validate inputs and launch a background scan."""
        if self.scan_thread and self.scan_thread.is_alive():
            return

        try:
            target = self.target_value.get().strip()
            start_port = int(self.start_port_value.get().strip())
            end_port = int(self.end_port_value.get().strip())
            validate_port_range(start_port, end_port)
            if not target:
                raise ValueError("Target is required.")
        except ValueError as exc:
            messagebox.showerror("Invalid input", str(exc))
            return

        self.current_results = []
        self.progress_value.set(0)
        self.status_value.set("Scanning...")
        self.export_button.configure(state=tk.DISABLED)
        self.scan_button.configure(state=tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL)
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.scan_thread = threading.Thread(
            target=self._scan_worker,
            args=(target, start_port, end_port),
            daemon=True,
        )
        self.scan_thread.start()

    def stop_scan(self) -> None:
        """Request scan cancellation."""
        self.scanner.stop()
        self.status_value.set("Stopping...")
        self.stop_button.configure(state=tk.DISABLED)

    def export_report(self) -> None:
        """Export current scan results to TXT or CSV."""
        if not self.current_results:
            messagebox.showinfo("No results", "Run a scan before exporting a report.")
            return

        default_name = f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        path = filedialog.asksaveasfilename(
            initialdir=REPORTS_DIR,
            initialfile=default_name,
            defaultextension=".csv",
            filetypes=[("CSV Report", "*.csv"), ("Text Report", "*.txt")],
        )
        if not path:
            return

        try:
            if path.lower().endswith(".txt"):
                export_to_txt(path, self.target_value.get().strip(), self.current_results)
            else:
                export_to_csv(path, self.target_value.get().strip(), self.current_results)
            messagebox.showinfo("Report exported", f"Report saved to:\n{path}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def _scan_worker(self, target: str, start_port: int, end_port: int) -> None:
        try:
            results = self.scanner.scan(
                target,
                start_port,
                end_port,
                progress_callback=self._scan_progress_callback,
                include_closed=True,
            )
            self.event_queue.put(("done", results))
        except Exception as exc:
            logging.exception("Scan failed")
            self.event_queue.put(("error", str(exc)))

    def _scan_progress_callback(self, completed: int, total: int, result: ScanResult) -> None:
        self.event_queue.put(("result", result))
        self.event_queue.put(("progress", (completed, total)))

    def _process_events(self) -> None:
        try:
            while True:
                event, payload = self.event_queue.get_nowait()
                if event == "result":
                    self._add_result(payload)
                elif event == "progress":
                    completed, total = payload
                    percent = (completed / total) * 100 if total else 0
                    self.progress_value.set(percent)
                    self.status_value.set(f"Scanned {completed}/{total} ports")
                elif event == "done":
                    self.current_results = payload
                    open_count = sum(1 for result in self.current_results if result.status == "Open")
                    self.status_value.set(f"Scan complete. Open ports: {open_count}")
                    self.scan_button.configure(state=tk.NORMAL)
                    self.stop_button.configure(state=tk.DISABLED)
                    self.export_button.configure(state=tk.NORMAL)
                elif event == "error":
                    self.status_value.set("Scan failed")
                    self.scan_button.configure(state=tk.NORMAL)
                    self.stop_button.configure(state=tk.DISABLED)
                    messagebox.showerror("Scan failed", str(payload))
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._process_events)

    def _add_result(self, result: ScanResult) -> None:
        hints = "; ".join(result.vulnerability_hints)
        tag = "open" if result.status == "Open" else "closed"
        self.tree.insert(
            "",
            tk.END,
            values=(result.port, result.service, result.status, result.banner, hints),
            tags=(tag,),
        )
