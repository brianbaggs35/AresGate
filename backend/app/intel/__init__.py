"""Threat intelligence: what outside services say about the internet addresses, domains and web
addresses that an incident involves.

A service is asked about one subject at a time, within the limits its access level allows, and
what it says is kept (``store``). The AI reads that as part of an incident, and a read-only tool
lets it ask about one address. Only what is on the internet is ever sent: an address on the home
network is never shown to a service, neither is the home's own address on the internet, nor a name
on the home network.
"""
