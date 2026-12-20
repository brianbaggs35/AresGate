"""What AresGate has learned of an address as a scanner, in a sentence for the AI to read. Nothing
here names an address or a block: the caller gives the address as the redactor shows it, so the
AI never reads the real one."""

from app.models import ProbeSource
from app.probes import learning

WHAT: dict[str, str] = {
    learning.SCANNER: "AresGate treats it as a known scanner, and sets aside its scanning",
    learning.WATCHING: "AresGate has seen it scan but has not called it a scanner yet",
    learning.TURNED: "it scanned before and AresGate has since seen it do more than scan",
    learning.LOUD: "the owner said to keep what it does loud, whatever it has done before",
}
HEADING = (
    "What AresGate has learned of the internet address as a scanner, from every incident it was "
    "behind over time (a scanner that tries to get in stops being set aside):"
)


def _times(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def line(row: ProbeSource, shown: str) -> str:
    """One address's history, as the AI reads it."""
    parts = [
        WHAT[row.status],
        f"{_times(row.scans, 'incident')} of only scanning on {_times(row.days, 'different day')}, "
        f"across {_times(row.ports, 'port')}",
    ]
    if row.others:
        parts.append(
            f"{_times(row.others, 'other incident')}, {row.escalations} of which went beyond "
            "scanning"
        )
    if row.internet_scanner:
        parts.append("GreyNoise has seen it scan the whole internet")
    if row.ai_quiet:
        parts.append("an AI that read one of its incidents called it a probe or noise")
    if row.owner_call == learning.CALL_SCANNER:
        parts.append("the owner said it is a scanner")
    return f"{shown}: {'; '.join(parts)}"
