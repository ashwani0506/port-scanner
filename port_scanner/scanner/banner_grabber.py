"""Safe banner grabbing helpers.

The functions in this module only perform lightweight connection and read
operations. They do not authenticate, brute force, fuzz, or execute exploits.
"""

from __future__ import annotations

import logging
import socket
import ssl


LOGGER = logging.getLogger(__name__)


HTTP_PORTS = {80, 8080, 8000, 8888}
HTTPS_PORTS = {443, 8443}


def _clean_banner(data: bytes) -> str:
    """Return a printable one-line banner."""
    if not data:
        return ""

    text = data.decode("utf-8", errors="replace")
    text = " ".join(text.replace("\r", "\n").split())
    return text[:300]


def grab_banner(host: str, port: int, timeout: float = 1.5) -> str:
    """Try to collect a small service banner from an open TCP port.

    Args:
        host: Target host name or IP address.
        port: Open TCP port to inspect.
        timeout: Socket timeout in seconds.

    Returns:
        A sanitized banner string, or an empty string when no banner is exposed.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            if port in HTTPS_PORTS:
                return _grab_https_banner(sock, host, port, timeout)

            if port in HTTP_PORTS:
                request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
                sock.sendall(request)
            else:
                _send_protocol_probe(sock, port)

            return _clean_banner(sock.recv(1024))
    except (socket.timeout, TimeoutError):
        return ""
    except OSError as exc:
        LOGGER.debug("Banner grab failed for %s:%s: %s", host, port, exc)
        return ""


def _grab_https_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    """Collect a minimal HTTPS response banner."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            tls_sock.settimeout(timeout)
            request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
            tls_sock.sendall(request)
            return _clean_banner(tls_sock.recv(1024))
    except (ssl.SSLError, OSError) as exc:
        LOGGER.debug("HTTPS banner grab failed for %s:%s: %s", host, port, exc)
        return ""


def _send_protocol_probe(sock: socket.socket, port: int) -> None:
    """Send harmless probes for services that commonly wait for client input."""
    probes = {
        25: b"EHLO port-scanner.local\r\n",
        110: b"CAPA\r\n",
        143: b"a001 CAPABILITY\r\n",
    }
    probe = probes.get(port)
    if probe:
        sock.sendall(probe)
