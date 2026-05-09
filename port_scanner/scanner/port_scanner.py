"""Multithreaded TCP port scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import csv
import logging
import queue
import socket
import threading
from pathlib import Path
from typing import Callable, Iterable

from scanner.banner_grabber import grab_banner
from scanner.vulnerability_checker import get_vulnerability_hints


LOGGER = logging.getLogger(__name__)

ProgressCallback = Callable[[int, int, "ScanResult"], None]


@dataclass(slots=True)
class ScanResult:
    """One scanned TCP port result."""

    port: int
    service: str
    status: str
    banner: str = ""
    vulnerability_hints: list[str] = field(default_factory=list)


class PortScanner:
    """Threaded TCP connect scanner with safe banner grabbing."""

    def __init__(self, timeout: float = 0.8, max_threads: int = 100) -> None:
        self.timeout = timeout
        self.max_threads = max(1, max_threads)
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self.results: list[ScanResult] = []

    def stop(self) -> None:
        """Signal active workers to stop as soon as possible."""
        self._stop_event.set()

    def reset(self) -> None:
        """Clear scanner state before a new scan."""
        self._stop_event.clear()
        self.results = []

    def scan(
        self,
        target: str,
        start_port: int,
        end_port: int,
        progress_callback: ProgressCallback | None = None,
        include_closed: bool = True,
    ) -> list[ScanResult]:
        """Scan a target host across an inclusive TCP port range."""
        self.reset()
        host = self.resolve_target(target)
        ports = list(range(start_port, end_port + 1))
        port_queue: queue.Queue[int] = queue.Queue()

        for port in ports:
            port_queue.put(port)

        total = len(ports)
        completed = 0

        def worker() -> None:
            nonlocal completed
            while not self._stop_event.is_set():
                try:
                    port = port_queue.get_nowait()
                except queue.Empty:
                    return

                result = self.scan_port(host, port)
                with self._lock:
                    completed += 1
                    if include_closed or result.status == "Open":
                        self.results.append(result)
                    current_completed = completed

                if progress_callback:
                    progress_callback(current_completed, total, result)

                port_queue.task_done()

        workers = [
            threading.Thread(target=worker, daemon=True)
            for _ in range(min(self.max_threads, total))
        ]

        LOGGER.info("Starting scan of %s (%s), ports %s-%s", target, host, start_port, end_port)
        for thread in workers:
            thread.start()
        for thread in workers:
            thread.join()

        self.results.sort(key=lambda item: item.port)
        LOGGER.info("Finished scan of %s. Ports completed: %s/%s", target, completed, total)
        return self.results

    def scan_port(self, host: str, port: int) -> ScanResult:
        """Scan a single TCP port with a connect check."""
        service = get_service_name(port)

        try:
            with socket.create_connection((host, port), timeout=self.timeout):
                banner = grab_banner(host, port, timeout=max(self.timeout, 1.0))
                hints = get_vulnerability_hints(port, service, banner)
                return ScanResult(
                    port=port,
                    service=service,
                    status="Open",
                    banner=banner or "No banner returned",
                    vulnerability_hints=hints,
                )
        except (socket.timeout, TimeoutError, ConnectionRefusedError, OSError):
            return ScanResult(port=port, service=service, status="Closed")

    @staticmethod
    def resolve_target(target: str) -> str:
        """Resolve a host name or IP address to an IPv4/IPv6 address."""
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Target is required.")

        try:
            return socket.gethostbyname(cleaned)
        except socket.gaierror as exc:
            raise ValueError(f"Unable to resolve target: {cleaned}") from exc


def get_service_name(port: int) -> str:
    """Return the registered TCP service name for a port when available."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def validate_port_range(start_port: int, end_port: int) -> None:
    """Validate an inclusive TCP port range."""
    if start_port < 1 or end_port > 65535:
        raise ValueError("Ports must be between 1 and 65535.")
    if start_port > end_port:
        raise ValueError("Start port must be less than or equal to end port.")


def export_to_csv(path: str | Path, target: str, results: Iterable[ScanResult]) -> None:
    """Export scan results to CSV."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Target", target])
        writer.writerow(["Generated", datetime.now().isoformat(timespec="seconds")])
        writer.writerow([])
        writer.writerow(["Port", "Service", "Status", "Banner", "Vulnerability Hints"])

        for result in results:
            writer.writerow(
                [
                    result.port,
                    result.service,
                    result.status,
                    result.banner,
                    " | ".join(result.vulnerability_hints),
                ]
            )


def export_to_txt(path: str | Path, target: str, results: Iterable[ScanResult]) -> None:
    """Export scan results to a readable text report."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        "Port Scanner & Vulnerability Checker Report",
        f"Target: {target}",
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        "",
    ]

    for result in results:
        lines.extend(
            [
                f"Port: {result.port}",
                f"Service: {result.service}",
                f"Status: {result.status}",
                f"Banner: {result.banner or '-'}",
                "Hints: " + ("; ".join(result.vulnerability_hints) or "-"),
                "-" * 72,
            ]
        )

    output_path.write_text("\n".join(lines), encoding="utf-8")
