"""Tell "the test target is down" apart from "SafeScope is broken".

badssl.com is a volunteer-run test site and is sometimes slow or unreachable
from CI runners. When a real-world scan cannot connect, this probe tries a
plain TCP + TLS handshake on its own (without verifying the certificate,
because the badssl hosts are broken on purpose). If the probe also fails, the
site itself is down and the test is skipped; if the probe succeeds, SafeScope
should have connected too, so the test still fails.

Used by tests/test_real_world.py and, as a script, by the Real-world scans
workflow:

    python tests/netprobe.py expired.badssl.com
"""

from __future__ import annotations

import socket
import ssl
import sys


def tls_reachable(host: str, port: int = 443, timeout: float = 10.0, attempts: int = 2) -> bool:
    """Return True if a TLS handshake with ``host`` completes, ignoring certificate errors."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for _ in range(attempts):
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    return True
        except (OSError, ssl.SSLError):
            continue
    return False


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python tests/netprobe.py HOST")
    target_host = sys.argv[1]
    ok = tls_reachable(target_host)
    print(f"{target_host}: {'reachable' if ok else 'unreachable'}")
    sys.exit(0 if ok else 1)
