"""Whether Autopilot is on."""

from datetime import datetime

from sqlalchemy.orm import Session

from app.models import AutopilotSettings


def enabled(db: Session) -> bool:
    """Whether Autopilot is on. Off until the owner turns it on."""
    row = db.get(AutopilotSettings, 1)
    return row is not None and row.enabled


def save(db: Session, on: bool, now: datetime) -> bool:
    """Turns it on or off, and says whether that changed it. The caller commits."""
    if on == enabled(db):
        return False
    row = db.get(AutopilotSettings, 1)
    if row is None:
        row = AutopilotSettings(id=1)
        db.add(row)
    row.enabled = on
    row.updated_at = now
    db.flush()
    return True
