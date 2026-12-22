"""Knocking: what the internet does at the door without getting in.

Most of what an internet-facing home network raises is addresses trying the handle: port scans,
probes, hits on reputation lists, and whatever the intrusion prevention stopped. Each
one is real, and none of them needs the owner. Added up across two or three programs they reach a
high confidence, which used to make each of them a threat, and the alerts buried the attack that
mattered.

So each signal is asked one question as it is filed: did it only knock? A password guess that was
let through did not: it reached a login. An incident whose signals all only knocked is *knocking*
(``Incident.knocking``), and ``app/incidents/attention.py`` sends it to the background, unless
something else says it is more. The answer is read from the signal alone and errs towards no:
whatever isn't recognised as knocking keeps the incident where it was.
"""

import re
from typing import Final

from app.incidents.episode import SCAN, activity_of
from app.incidents.subject import Signal
from app.threats import stages

# How the OPNsense collector says in a summary that Suricata stopped the packet.
_BLOCKED: Final = re.compile(r"\(blocked\)")
# Words that mean something got in or that it is one of ours doing the knocking.
_NOT_KNOCKING: Final = re.compile(
    r"\bsuccess(?:ful(?:ly)?)?\b|\bsucceeded\b|\baccepted\b|\bsession\s+opened\b|\blogged\s+in\b"
    r"|\boutbound\b|\boutgoing\b",
    re.IGNORECASE,
)


def is_knocking(signal: Signal) -> bool:
    """Whether a signal is only an address on the internet trying the door: a ban of it, something
    of its that was blocked, or a scan or probe of the ports. Never a sign that it worked,
    anything that started on this network, a password guess or an attempted exploit that was let
    through."""
    # A ban is the answer to knocking: it was already turned away.
    if signal.kind == "decision":
        return True
    stage = stages.stage_of(signal)
    source = signal.src_address
    words = f"{signal.signature or ''} {signal.summary}"
    if stage == stages.FOOTHOLD or source is None or not source.is_global:
        return False
    if _NOT_KNOCKING.search(words):
        return False
    if _BLOCKED.search(signal.summary):
        return True
    return stage != stages.ACCESS and activity_of(signal) == SCAN
