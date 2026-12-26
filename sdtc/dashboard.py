"""Stage 6: Telemetry & Security Dashboard (no secrets in logs)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

from rich.console import Console
from rich.table import Table

SECRET_PATTERNS = [
    re.compile(r"(private_key|send_key|recv_key|session_key|secret)\s*[:=]\s*\S+", re.IGNORECASE),
]


def redact_secrets(message: str) -> str:
    """Redact any accidental secret key/token material from log lines."""
    out = message
    for pat in SECRET_PATTERNS:
        out = pat.sub(r"\1=[REDACTED]", out)
    return out


@dataclass
class DashboardState:
    events: List[str] = field(default_factory=list)
    packets_ok: int = 0
    packets_dropped_security: int = 0
    replays_blocked: int = 0
    rekeys_completed: int = 0

    def log(self, msg: str) -> None:
        self.events.append(redact_secrets(msg))

    def render(self, console: Console | None = None) -> None:
        c = console or Console()
        table = Table(title="SDTC Security & Telemetry Dashboard")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Authenticated Packets", str(self.packets_ok))
        table.add_row("Security Drops (Tamper/Bad Tag)", str(self.packets_dropped_security))
        table.add_row("Replays Blocked", str(self.replays_blocked))
        table.add_row("Rekeys Completed", str(self.rekeys_completed))
        c.print(table)
