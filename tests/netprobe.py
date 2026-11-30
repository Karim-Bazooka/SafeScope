"""Tell "the test site misbehaved" apart from "SafeScope is broken".

badssl.com is a volunteer-run test site. From CI runners it is sometimes down,
and sometimes up but resetting connections in the middle of a scan. Neither is
a SafeScope bug, but both used to turn the Real-world scans workflow red.

Two tools:

* ``tls_reachable(host)``: a plain TCP + TLS handshake, done independently of
  SafeScope and without verifying the certificate (badssl hosts are broken on
  purpose).
* ``network_errors(findings)``: the ``error`` findings caused by the network
  (reset, timeout, refused...). A crashed check (``*.crash``) or any other
  error is never counted here, so real bugs still fail.

Command line, used by .github/workflows/real-world.yml::

    python tests/netprobe.py HOST            # exit 0 reachable, 1 unreachable
    python tests/netprobe.py --check FILE    # exit 0 clean, 2 network errors only, 1 other errors
"""

from __future__ import annotations

import json
import socket
import ssl
import sys
from collections.abc import Iterable, Mapping
from typing import Any

# Words that appear in SafeScope's error descriptions when the network, not the code, failed.
NETWORK_HINTS = (
    "reset",
    "timed out",
    "timeout",
    "refused",
    "unreachable",
    "eof",
    "broken pipe",
    "closed",
    "temporarily",
    "time budget",
)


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


def _field(f: Any, name: str) -> str:
    value = f.get(name, "") if isinstance(f, Mapping) else getattr(f, name, "")
    return str(getattr(value, "value", value))


def error_findings(findings: Iterable[Any]) -> list[Any]:
    return [f for f in findings if _field(f, "status") == "error"]


def is_network_error(f: Any) -> bool:
    if _field(f, "id").endswith(".crash"):
        return False
    text = (_field(f, "description") + " " + _field(f, "evidence")).lower()
    return any(hint in text for hint in NETWORK_HINTS)


def network_errors(findings: Iterable[Any]) -> list[str]:
    """Descriptions of error findings caused by the network. Empty if there are none."""
    return [f"{_field(f, 'id')}: {_field(f, 'description')}" for f in error_findings(findings) if is_network_error(f)]


def check_report(path: str) -> int:
    findings = json.load(open(path, encoding="utf-8"))["findings"]
    errors = error_findings(findings)
    if not errors:
        return 0
    real = [f for f in errors if not is_network_error(f)]
    for f in errors:
        print(f"{'network' if is_network_error(f) else 'ERROR  '} {_field(f, 'id')}: {_field(f, 'description')}")
    return 1 if real else 2


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        sys.exit(check_report(sys.argv[2]))
    if len(sys.argv) != 2:
        sys.exit("usage: python tests/netprobe.py HOST | --check REPORT.json")
    target_host = sys.argv[1]
    ok = tls_reachable(target_host)
    print(f"{target_host}: {'reachable' if ok else 'unreachable'}")
    sys.exit(0 if ok else 1)
