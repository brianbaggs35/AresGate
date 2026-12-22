"""Autopilot: one switch that lets AresGate run itself. Off until the owner turns it on.

While it is on, the AI's decisions count without waiting to be reviewed, what it is sure is a false
positive is cleared, old and repeated incidents are closed and settled findings leave Mission
control (``pilot.py``). It only ever changes AresGate's own records, never the network or a program
that reports to AresGate, and everything it does can be taken back."""
