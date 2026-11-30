"""Accept known findings (``safescope.toml``) and compare scans with a baseline.

Teams often decide not to fix something yet - a CSP they cannot add before a
refactor, say. Without a way to record that decision they either drop the CI
gate or live with a red pipeline. This module lets them write the decision
down, with a reason and an optional expiry date, and keeps the gate for
everything else.

An accepted finding is *not* hidden and does *not* change the score or grade:
the site still has the problem. It is only marked ``accepted`` and ignored by
``--fail-on``.

Config file::

    # safescope.toml
    [accept]
    "headers.csp.missing" = "Tracked in JIRA-123"
    "cookies.secure.missing" = { reason = "legacy admin panel", expires = 2027-03-01 }
"""

from __future__ import annotations

import dataclasses
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from safescope.models import ScanResult

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on the Python 3.10 CI job only
    try:
        import tomli as tomllib
    except ImportError:  # keep SafeScope dependency-free; only config files need it
        tomllib = None

#: File picked up automatically from the working directory when present.
DEFAULT_CONFIG = "safescope.toml"

#: Reason recorded on findings that already existed in the baseline scan.
BASELINE_REASON = "unchanged since baseline"

# check family, then one or more dot-separated parts (cookie names keep their case: cookies.PHPSESSID.flags)
_FINDING_ID = re.compile(r"^[a-z][a-z0-9_]*(\.[^\s.]+)+$")
_TOP_LEVEL_KEYS = {"accept"}
_ENTRY_KEYS = {"reason", "expires"}


class PolicyError(ValueError):
    """A config or baseline file that cannot be used. The message is shown to the user."""


@dataclass(frozen=True)
class Acceptance:
    finding_id: str
    reason: str
    expires: date | None = None

    def is_active(self, today: date) -> bool:
        return self.expires is None or today <= self.expires


@dataclass(frozen=True)
class Policy:
    accept: dict[str, Acceptance] = dataclasses.field(default_factory=dict)
    source: str = ""


def _parse_entry(finding_id: str, value: Any, where: str) -> Acceptance:
    if not _FINDING_ID.match(finding_id):
        raise PolicyError(
            f"{where}: {finding_id!r} is not a finding id (expected something like 'headers.csp.missing'; "
            "'safescope scan -f json' shows the ids)"
        )
    if isinstance(value, str):
        reason, expires = value, None
    elif isinstance(value, dict):
        unknown = set(value) - _ENTRY_KEYS
        if unknown:
            allowed = ", ".join(sorted(_ENTRY_KEYS))
            raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)} for {finding_id!r} (allowed: {allowed})")
        reason = value.get("reason", "")
        expires = value.get("expires")
        if not isinstance(reason, str):
            raise PolicyError(f"{where}: reason for {finding_id!r} must be text")
        # TOML dates arrive as datetime.date; a full timestamp (datetime) or a quoted string is refused.
        if expires is not None and (not isinstance(expires, date) or isinstance(expires, datetime)):
            raise PolicyError(f"{where}: expires for {finding_id!r} must be a date like 2027-03-01 (no quotes)")
    else:
        raise PolicyError(f"{where}: {finding_id!r} must be a reason (text) or {{ reason = ..., expires = ... }}")
    if not reason.strip():
        raise PolicyError(f"{where}: {finding_id!r} needs a reason, so the next person knows why it was accepted")
    return Acceptance(finding_id, reason.strip(), expires)


def parse_policy(text: str, where: str = DEFAULT_CONFIG) -> Policy:
    if tomllib is None:  # pragma: no cover - Python 3.10 without the optional extra
        raise PolicyError(f"{where}: reading config files on Python 3.10 needs: pip install 'safescope-scanner[toml]'")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{where}: not valid TOML: {exc}") from exc
    unknown = set(data) - _TOP_LEVEL_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown section(s) {sorted(unknown)} (supported: [accept])")
    table = data.get("accept", {})
    if not isinstance(table, dict):
        raise PolicyError(f"{where}: 'accept' must be a table: [accept]")
    accept = {fid: _parse_entry(fid, value, where) for fid, value in table.items()}
    return Policy(accept=accept, source=where)


def load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    return parse_policy(text, str(path))


def apply_policy(result: ScanResult, policy: Policy, today: date | None = None) -> list[str]:
    """Mark accepted problems on ``result`` in place. Returns warnings for expired acceptances."""
    today = today or date.today()
    warnings: list[str] = []
    accepted: list[str] = []
    expired: list[str] = []
    for i, f in enumerate(result.findings):
        rule = policy.accept.get(f.id)
        if rule is None or not f.is_problem or f.accepted:
            continue
        if rule.is_active(today):
            result.findings[i] = dataclasses.replace(f, accepted=rule.reason)
            accepted.append(f.id)
        else:
            expired.append(f.id)
            warnings.append(
                f"acceptance of {f.id} expired on {rule.expires} ({policy.source}); it counts for --fail-on again"
            )
    if accepted:
        result.metadata["accepted"] = accepted
    if expired:
        result.metadata["expired_acceptances"] = expired
    return warnings


# --- baseline ---------------------------------------------------------------------------------


def load_baseline(path: Path) -> list[ScanResult]:
    """Read a JSON report (single or multi-target) written by ``safescope scan -f json``."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"baseline {path} is not JSON: {exc}") from exc
    docs = data["results"] if isinstance(data, dict) and "results" in data else [data]
    try:
        return [ScanResult.from_dict(d) for d in docs]
    except ValueError as exc:
        raise PolicyError(f"baseline {path}: {exc}") from exc


def _key(target: str) -> str:
    return target.strip().lower().rstrip("/")


def apply_baseline(result: ScanResult, baseline: Iterable[ScanResult]) -> None:
    """Mark problems that already existed (same id, same or higher severity) as accepted.

    A target that is not in the baseline is compared with nothing, so all of
    its problems count as new. A finding whose severity went up counts as new.
    """
    keys = {_key(result.target), _key(result.final_url)}
    known: dict[str, int] = {}
    matched = False
    for old in baseline:
        if keys & {_key(old.target), _key(old.final_url)}:
            matched = True
            for f in old.problems:
                known[f.id] = max(known.get(f.id, -1), int(f.severity))
    new = 0
    for i, f in enumerate(result.findings):
        if not f.is_problem or f.accepted:
            continue
        if f.id in known and int(f.severity) <= known[f.id]:
            result.findings[i] = dataclasses.replace(f, accepted=BASELINE_REASON)
        else:
            new += 1
    result.metadata["baseline"] = {"matched": matched, "new_or_worse": new}
