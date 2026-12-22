"""Web servers on this machine that answer like the systems AresGate connects to, with or without
TLS. The backend's tests use them to make real connections, and the Playwright tests start them
through the harness (``/api/__test__/stand-ins``), so the web app can connect to something.

They are only as faithful as the products' documentation: the paths, the way of signing in and
the shape of the answers that AresGate relies on.
"""

import base64
import json
import re
import socket
import ssl
import struct
import tempfile
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from app.integrations.netguard import fingerprint_of
from app.integrations.registry import OPNSENSE_MODULES


@dataclass
class Seen:
    """A request the server received."""

    method: str
    target: str
    headers: dict[str, str]
    body: bytes

    @property
    def path(self) -> str:
        return self.target.partition("?")[0]


@dataclass
class Answer:
    status: int = 200
    body: str | bytes = ""
    headers: dict[str, str] = field(default_factory=lambda: {})
    # Close the connection without answering.
    drop: bool = False
    # Wait this long (seconds) before answering.
    delay: float = 0.0
    # Say nothing of how long the body is and close the connection after it, which is how a web
    # server that builds its answer as it goes (ntopng's scripts) ends one.
    unsized: bool = False


Handler = Callable[[Seen], Answer]


@dataclass(frozen=True)
class Certificate:
    pem: str
    key_pem: str
    der: bytes

    @property
    def fingerprint(self) -> str:
        return fingerprint_of(self.der)


def make_certificate(name: str = "localhost", days: int = 30) -> Certificate:
    """A self-signed certificate for localhost and 127.0.0.1."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(name), x509.IPAddress(ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return Certificate(
        pem=certificate.public_bytes(serialization.Encoding.PEM).decode(),
        key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        der=certificate.public_bytes(serialization.Encoding.DER),
    )


@dataclass(frozen=True)
class Chain:
    """A certificate authority, an intermediate authority it signed and a certificate that one
    signed, as a public authority such as Let's Encrypt issues them. ``leaf`` serves the
    certificate alone (a ``cert.pem``), which leaves out the intermediate; ``full`` serves it
    followed by the intermediate (a ``fullchain.pem``)."""

    root_pem: str
    intermediate_pem: str
    leaf: Certificate
    full: Certificate


def make_chain(
    name: str = "localhost",
    *,
    dns_names: Sequence[str] = ("localhost",),
    address: bool = True,
    begins_days_ago: int = 1,
    lasts_days: int = 30,
    issuer_url: str | None = None,
    authority_key_usage: bool = True,
) -> Chain:
    """A root, an intermediate and a certificate for ``dns_names`` (and 127.0.0.1 if ``address``)
    that the intermediate signed, valid from ``begins_days_ago`` days ago for ``lasts_days`` days
    from now. The certificate says where to get the intermediate if ``issuer_url`` is given. The
    authorities have no key usage extension if ``authority_key_usage`` is false, as the ones
    OpenSSL's ``req -x509`` makes (Wazuh's root-ca.pem is one)."""
    now = datetime.now(UTC)

    def sign(
        subject: str,
        signer_name: str,
        public: ec.EllipticCurvePublicKey,
        signer: ec.EllipticCurvePrivateKey,
        signer_public: ec.EllipticCurvePublicKey,
        *,
        authority: bool,
        extra: Sequence[x509.ExtensionType] = (),
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, signer_name)]))
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=begins_days_ago))
            .not_valid_after(now + timedelta(days=lasts_days))
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_public), critical=False
            )
        )
        if authority and authority_key_usage:
            builder = builder.add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                critical=True,
            )
        for extension in extra:
            builder = builder.add_extension(extension, critical=False)
        return builder.sign(signer, hashes.SHA256())

    root_key, intermediate_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in "123")
    # A root's certificate is signed by itself.
    root = sign(
        "Test Root",
        "Test Root",
        root_key.public_key(),
        root_key,
        root_key.public_key(),
        authority=True,
    )
    intermediate = sign(
        "Test Intermediate",
        "Test Root",
        intermediate_key.public_key(),
        root_key,
        root_key.public_key(),
        authority=True,
    )
    names: list[x509.GeneralName] = [x509.DNSName(dns) for dns in dns_names]
    if address:
        names.append(x509.IPAddress(ip_address("127.0.0.1")))
    # cryptography 51 refuses an empty list of names: no names, no extension.
    extras: list[x509.ExtensionType] = [x509.SubjectAlternativeName(names)] if names else []
    if issuer_url:
        access = x509.AccessDescription(
            AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(issuer_url)
        )
        extras.append(x509.AuthorityInformationAccess([access]))
    leaf = sign(
        name,
        "Test Intermediate",
        leaf_key.public_key(),
        intermediate_key,
        intermediate_key.public_key(),
        authority=False,
        extra=extras,
    )

    def pem(certificate: x509.Certificate) -> str:
        return certificate.public_bytes(serialization.Encoding.PEM).decode()

    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    der = leaf.public_bytes(serialization.Encoding.DER)
    return Chain(
        root_pem=pem(root),
        intermediate_pem=pem(intermediate),
        leaf=Certificate(pem=pem(leaf), key_pem=key_pem, der=der),
        full=Certificate(pem=pem(leaf) + pem(intermediate), key_pem=key_pem, der=der),
    )


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        # A client that doesn't like the certificate hangs up mid-handshake: that's a test, not
        # a problem.
        pass


class StubServer:
    """Answers every request with what ``handler`` says, and keeps what it was asked."""

    def __init__(self, handler: Handler, certificate: Certificate | None = None) -> None:
        self.seen: list[Seen] = []
        self.certificate = certificate
        outer = self

        class Requests(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                seen = Seen(
                    self.command,
                    self.path,
                    {name.lower(): value for name, value in self.headers.items()},
                    self.rfile.read(length) if length else b"",
                )
                outer.seen.append(seen)
                answer = handler(seen)
                if answer.delay:
                    threading.Event().wait(answer.delay)
                if answer.drop:
                    self.close_connection = True
                    return
                body = answer.body.encode() if isinstance(answer.body, str) else answer.body
                self.send_response(answer.status)
                if answer.unsized:
                    self.send_header("Connection", "close")
                else:
                    self.send_header("Content-Length", str(len(body)))
                for name, value in answer.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _answer

            def log_message(self, format: str, *args: object) -> None:
                pass

        self._server = _Server(("127.0.0.1", 0), Requests)
        self._server.daemon_threads = True
        self._directory: tempfile.TemporaryDirectory[str] | None = None
        if certificate:
            self._directory = tempfile.TemporaryDirectory()
            chain, key = (
                Path(self._directory.name, "chain.pem"),
                Path(self._directory.name, "key.pem"),
            )
            chain.write_text(certificate.pem)
            key.write_text(certificate.key_pem)
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(chain, key)
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"{'https' if self.certificate else 'http'}://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)
        if self._directory:
            self._directory.cleanup()


def _json(body: object, status: int = 200) -> Answer:
    return Answer(
        status=status, body=json.dumps(body), headers={"Content-Type": "application/json"}
    )


def _pieces(text: str, size: int = 12) -> list[str]:
    """A text cut into the pieces a model writes it in."""
    return [text[at : at + size] for at in range(0, len(text), size)] or [""]


def _events(*events: tuple[str, object]) -> Answer:
    """Server-sent events, as Anthropic and OpenAI answer a request that asks for a stream."""
    body = "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events)
    return Answer(body=body, headers={"Content-Type": "text/event-stream"})


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def ntopng(
    token: str,
    hosts: Sequence[Mapping[str, object]] = (),
    interface: Mapping[str, object] | None = None,
    flow_alerts: Sequence[Mapping[str, object]] = (),
    host_alerts: Sequence[Mapping[str, object]] = (),
    *,
    listed: Sequence[Mapping[str, object]] = (),
    busy_ids: Collection[str] = ("0",),
    capture: bytes | None = None,
    extras: Mapping[str, NtopngExtra] | None = None,
) -> Handler:
    """ntopng's REST API with one authentication token. Given ``capture`` (a pcap file) it also
    sends that as the live capture of a host, as ntopng does. A login it refuses is sent to its
    login page, as ntopng does, not answered with a 401, and so is anything it doesn't have. Every
    answer is wrapped as ntopng wraps them, with ``rc`` and ``rsp``. It has two interfaces unless
    ``listed`` says otherwise: ``0`` (``eth0``) carries everything given here, and ``1`` (``eth1``,
    named LAN) has seen nothing. The interfaces whose ID is among ``busy_ids`` carry everything
    given here, and the others have seen nothing. An interface it doesn't have is refused with a
    400, as ntopng does. It gives the hosts of the local network when asked for ``mode=local``, and
    the alerts that began between the times asked for, newest first and no more than ``length``.
    ``extras`` gives more endpoints by path: each is called with the query and whether the
    interface is a busy one, and answers with what goes in ``rsp``, or None for a host it doesn't
    have, which ntopng refuses."""
    interfaces = listed or _NTOPNG_INTERFACES
    known = [[str(item["ifid"])] for item in interfaces]

    def handle(seen: Seen) -> Answer:
        if seen.headers.get("authorization") != f"Token {token}":
            return Answer(status=302, headers={"Location": "/lua/login.lua"})
        query = parse_qs(urlsplit(seen.target).query)
        if seen.path == "/lua/rest/v2/get/ntopng/interfaces.lua":
            return _ntopng_answer(interfaces)
        busy = query.get("ifid", [""])[0] in busy_ids
        answers: dict[str, Callable[[], Answer]] = {
            "/lua/rest/v2/get/host/active.lua": lambda: _ntopng_hosts(query, hosts if busy else ()),
            "/lua/rest/v2/get/interface/data.lua": lambda: _ntopng_answer(
                (interface or {}) if busy else _NTOPNG_QUIET
            ),
            "/lua/rest/v2/get/flow/alert/list.lua": lambda: _ntopng_alerts(
                query, flow_alerts if busy else ()
            ),
            "/lua/rest/v2/get/host/alert/list.lua": lambda: _ntopng_alerts(
                query, host_alerts if busy else ()
            ),
        }
        for path, lookup in (extras or {}).items():
            answers[path] = lambda lookup=lookup: _ntopng_extra(lookup, query, busy)
        if capture is not None:
            sent = Answer(body=capture, headers={"Content-Type": "application/vnd.tcpdump.pcap"})
            answers["/lua/rest/v2/get/pcap/live_traffic.lua"] = lambda: sent
        if seen.path not in answers:
            return Answer(status=302, headers={"Location": "/lua/login.lua"})
        if query.get("ifid") not in known:
            return _ntopng_answer({}, "INVALID_INTERFACE", -2, status=400)
        return answers[seen.path]()

    return handle


# What answers a question the stand-in gets for one more endpoint: the query it came with and
# whether the interface is a busy one, and what goes in ``rsp``.
NtopngExtra = Callable[[Mapping[str, Sequence[str]], bool], object]


def answers(rsp: object) -> NtopngExtra:
    """An extra endpoint that always answers with ``rsp``, or with a refusal for None."""
    return lambda _query, _busy: rsp


def _ntopng_extra(lookup: NtopngExtra, query: Mapping[str, Sequence[str]], busy: bool) -> Answer:
    found = lookup(query, busy)
    if found is None:
        return _ntopng_answer({}, "NOT_FOUND", -3, status=404)
    return _ntopng_answer(found)


# The interfaces the stand-in has, as ntopng lists them, and what the quiet one has seen.
_NTOPNG_INTERFACES = [
    {
        "ifid": 0,
        "ifname": "eth0",
        "name": "eth0",
        "is_packet_interface": True,
        "is_pcap_interface": False,
        "is_zmq_interface": False,
    },
    {
        "ifid": 1,
        "ifname": "eth1",
        "name": "LAN",
        "is_packet_interface": True,
        "is_pcap_interface": False,
        "is_zmq_interface": False,
    },
]
# The interfaces of an OPNsense firewall's ntopng: numbered from 1, with gaps, and the loopback
# among them.
_NTOPNG_FIREWALL = [
    {
        "ifid": ifid,
        "ifname": ifname,
        "name": name,
        "is_packet_interface": True,
        "is_pcap_interface": False,
        "is_zmq_interface": False,
    }
    for ifid, ifname, name in (
        (1, "igc0", "WAN"),
        (2, "igc1", "LAN"),
        (3, "lo0", "lo0"),
        (6, "ovpns1", "ovpns1"),
    )
]
_NTOPNG_QUIET = {
    "ifid": "1",
    "ifname": "eth1",
    "bytes": 0,
    "bytes_download": 0,
    "bytes_upload": 0,
    "num_hosts": 0,
    "num_local_hosts": 0,
    "num_devices": 0,
    "num_flows": 0,
}


def _ntopng_hosts(
    query: Mapping[str, Sequence[str]], hosts: Sequence[Mapping[str, object]]
) -> Answer:
    local = query.get("mode") == ["local"]
    found = [host for host in hosts if host.get("is_localhost") or not local]
    return _ntopng_answer({"perPage": -1, "currentPage": 0, "data": found})


def _ntopng_answer(
    rsp: object, rc_str: str = "OK", rc: int = 0, status: int = 200, **more: object
) -> Answer:
    hr = "Success" if rc == 0 else rc_str
    return _json({"rc": rc, "rc_str": rc_str, "rc_str_hr": hr, "rsp": rsp, **more}, status)


def _ntopng_alerts(
    query: Mapping[str, Sequence[str]], alerts: Sequence[Mapping[str, object]]
) -> Answer:
    begin, end = (int(query.get(key, ["0"])[0]) for key in ("epoch_begin", "epoch_end"))
    found = sorted(
        (alert for alert in alerts if begin <= _ntopng_began(alert) <= end),
        key=_ntopng_began,
        reverse=True,
    )
    records = found[: int(query.get("length", ["100"])[0])]
    return _ntopng_answer(
        {"records": records, "stats": {}},
        draw=0,
        recordsTotal=len(found),
        recordsFiltered=len(found),
    )


def _ntopng_began(alert: Mapping[str, object]) -> int:
    return int(cast("Mapping[str, int]", alert["tstamp"])["value"])


def pcap_file(frames: Sequence[bytes], *, start: int = 1_700_000_000, link: int = 1) -> bytes:
    """A classic pcap file (microseconds, little-endian) of the frames, a tenth of a second
    apart."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
    for number, frame in enumerate(frames):
        out += struct.pack(
            "<IIII", start + number // 10, number % 10 * 100_000, len(frame), len(frame)
        )
        out += frame
    return bytes(out)


def _ip4(text: str) -> bytes:
    return socket.inet_aton(text)


def ethernet_tcp(
    source: str, destination: str, source_port: int, destination_port: int, flags: int, data: bytes
) -> bytes:
    """An Ethernet frame holding an IPv4 packet holding a TCP segment (no checksums, which a
    reader of headers doesn't check)."""
    tcp = struct.pack(">HHIIBBHHH", source_port, destination_port, 0, 0, 5 << 4, flags, 1024, 0, 0)
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(data), 0, 0, 64, 6, 0,
        _ip4(source), _ip4(destination),
    )  # fmt: skip
    return bytes(12) + b"\x08\x00" + ip + tcp + data


def ethernet_udp(
    source: str, destination: str, source_port: int, destination_port: int, data: bytes
) -> bytes:
    udp = struct.pack(">HHHH", source_port, destination_port, 8 + len(data), 0)
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 28 + len(data), 0, 0, 64, 17, 0,
        _ip4(source), _ip4(destination),
    )  # fmt: skip
    return bytes(12) + b"\x08\x00" + ip + udp + data


def sample_ntopng_capture(host: str = "192.168.1.20") -> bytes:
    """What ntopng's live capture of a host sends: a TCP handshake and a web request with its
    answer, and a DNS question."""
    server = "93.184.216.34"
    return pcap_file(
        [
            ethernet_tcp(host, server, 50000, 80, 0x02, b""),
            ethernet_tcp(server, host, 80, 50000, 0x12, b""),
            ethernet_tcp(host, server, 50000, 80, 0x10, b""),
            ethernet_tcp(host, server, 50000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            ethernet_tcp(server, host, 80, 50000, 0x18, b"HTTP/1.1 200 OK\r\n"),
            ethernet_udp(host, "192.168.1.1", 53123, 53, b"\x12\x34\x01\x00example"),
        ]
    )


def sample_ntopng_hosts(now: datetime) -> list[dict[str, object]]:
    """Four hosts in the form ntopng's active hosts answer gives them: two devices in the
    broadcast domain, one with a name and one only with an address, a local host behind a router
    (whose MAC address is the router's, so it is no device) and a remote host, which a question
    about the local network leaves out."""

    def host(
        address: str, mac: str, name: str, *, sent: int, received: int, **more: object
    ) -> dict[str, object]:
        return {
            "key": address.replace(".", "__"),
            "ip": address,
            "mac": mac,
            "name": name,
            "vlan": 0,
            "os": 0,
            "country": "",
            "is_blacklisted": False,
            "first_seen": int((now - timedelta(hours=5)).timestamp()),
            "last_seen": int(now.timestamp()),
            "num_alerts": 0,
            "score": {"total": 12, "as_client": 12, "as_server": 0},
            "thpt": {"pps": 3.5, "bps": 8200.0},
            "bytes": {"total": sent + received, "sent": sent, "recvd": received},
            "num_flows": {"total": 6, "as_client": 5, "as_server": 1},
            "is_localhost": True,
            "is_multicast": False,
            "is_broadcast": False,
            "is_broadcast_domain": True,
            **more,
        }

    return [
        host("192.168.1.20", "52:54:00:aa:bb:20", "web1", sent=48_213_907, received=9_120_433),
        host("192.168.1.41", "52:54:00:aa:bb:41", "192.168.1.41", sent=1_204_330, received=88_340),
        host(
            "192.168.2.15",
            "52:54:00:00:00:01",
            "printer [192.168.2.15]",
            sent=5_120,
            received=2_048,
            is_broadcast_domain=False,
        ),
        host(
            "8.241.92.250",
            "52:54:00:00:00:01",
            "8.241.92.250",
            sent=2_322_624,
            received=34_148,
            is_localhost=False,
            is_broadcast_domain=False,
            country="US",
        ),
    ]


def sample_ntopng_interface() -> dict[str, object]:
    """What ntopng's interface data answer holds, as its documentation shows it (the members that
    AresGate reads, with plausible numbers)."""
    return {
        "ifid": "0",
        "ifname": "eth0",
        "speed": 1000,
        "bytes_download": 912_340_221,
        "bytes_upload": 104_220_113,
        "packets_download": 1_204_330,
        "packets_upload": 988_120,
        "drops": 3,
        "local2remote": 84_220_113,
        "remote2local": 902_340_221,
        "num_hosts": 41,
        "num_local_hosts": 18,
        "num_devices": 16,
        "num_flows": 212,
        "engaged_alerts": 2,
        "throughput_bps": 149.56,
    }


def _ntopng_alert(
    now: datetime, minutes: float, row_id: int, severity: int, name: str, **more: object
) -> dict[str, object]:
    began = int((now - timedelta(minutes=minutes)).timestamp())
    return {
        "row_id": str(row_id),
        "tstamp": {"value": began, "label": "just now"},
        "alert_id": {"value": str(10 + row_id), "label": f"<b>{name}</b>"},
        "score": {"value": 100, "label": "100"},
        "severity": {"value": severity, "label": "<i class='fas'></i>"},
        "count": 1,
        "msg": {"name": name, "fullname": f"<b>{name}</b>", "description": f"<b>{name}</b> found"},
        **more,
    }


def sample_ntopng_flow_alerts(now: datetime) -> list[dict[str, object]]:
    """Three alerts for flows, as ntopng lists them: a device talking to a blacklisted address
    and a self-signed certificate, newest first, and one from two hours ago, which a search of
    the last half hour leaves out."""

    def flow(
        minutes: float, row_id: int, severity: int, name: str, client: str, server: str, port: int
    ) -> dict[str, object]:
        return _ntopng_alert(
            now,
            minutes,
            row_id,
            severity,
            name,
            family="flow",
            alert_name=name,
            cli_ip={"value": client, "ip": client, "label": client, "country": ""},
            srv_ip={"value": server, "ip": server, "label": server, "country": "US"},
            cli_port={"value": "51514", "label": ""},
            srv_port={"value": str(port), "label": "https"},
            proto={"value": "6", "label": "TCP"},
            total_bytes=4_096,
        )

    return [
        flow(1, 101, 5, "Blacklisted Flow", "192.168.1.41", "203.0.113.9", 443),
        flow(8, 100, 4, "TLS Certificate Selfsigned", "192.168.1.20", "198.51.100.30", 8443),
        flow(120, 99, 5, "Blacklisted Flow", "192.168.1.41", "203.0.113.10", 443),
    ]


def sample_ntopng_host_alerts(now: datetime) -> list[dict[str, object]]:
    """Two alerts for hosts: one that scanned others, and one that was scanned."""

    def host(minutes: float, row_id: int, name: str, address: str, role: str) -> dict[str, object]:
        return _ntopng_alert(
            now,
            minutes,
            row_id,
            4,
            name,
            family="host",
            alert_name=name,
            ip={"value": address, "label": address, "is_local": True},
            role={"label": role, "value": role},
        )

    return [
        host(4, 52, "Scan Attacker", "192.168.1.41", "attacker"),
        host(6, 51, "Scan Victim", "192.168.1.20", "victim"),
    ]


def sample_ntopng_extras(now: datetime) -> dict[str, NtopngExtra]:
    """What ntopng's other endpoints answer for the hosts of ``sample_ntopng_hosts``, as the
    source and the REST API v2 examples have them: the application protocols of the interface and
    of two of the hosts (the printer is one ntopng has forgotten, which it refuses), the active
    flows, the alerts of an interface, a network, a device and ntopng itself, the alert counters
    and the details of the two hosts. All of them are of the busy interface only."""
    protocols = {
        "192.168.1.20": [("TLS", 41_220_113), ("DNS", 1_204_330), ("SSH", 88_340)],
        "192.168.1.41": [("YouTube", 512_220_113), ("TLS", 20_220_113), ("DNS", 304_330)],
    }
    details = {
        "192.168.1.20": {
            "ip": "192.168.1.20",
            "name": "web1",
            "os": 4,
            "os_detail": "",
            "asn": 0,
            "asname": "",
            "country": "",
            "ja4_fingerprint": {
                "t13d1516h2_8daaf6152771_b186095e22b6": {
                    "app_name": "curl",
                    "num_uses": 41,
                    "is_malicious": False,
                }
            },
            "hassh_fingerprint": {},
            "tcp_fingerprint": "2:128:1460:65535:1,3,1,1,4",
        },
        "192.168.1.41": {
            "ip": "192.168.1.41",
            "name": "192.168.1.41",
            "os": 1,
            "os_detail": "Windows 11",
            "asn": 64512,
            "asname": "Example Home ISP",
            "country": "CA",
            "ja4_fingerprint": {
                "t13d1517h2_8daaf6152771_b0da82dd1658": {
                    "app_name": "Chrome",
                    "num_uses": 310,
                    "is_malicious": False,
                },
                "t13d190900_9dc949149365_97f8aa674fd9": {
                    "app_name": "",
                    "num_uses": 4,
                    "is_malicious": True,
                },
            },
        },
    }

    def host_of(query: Mapping[str, Sequence[str]]) -> str:
        return query.get("host", [""])[0]

    def interface_protocols(_query: Mapping[str, Sequence[str]], busy: bool) -> object:
        sample = [("TLS", 612_340_221), ("QUIC", 204_220_113), ("DNS", 20_120_433)]
        return _l7(sample if busy else [])

    def host_protocols(query: Mapping[str, Sequence[str]], busy: bool) -> object:
        found = protocols.get(host_of(query))
        return None if found is None else _l7(found if busy else [])

    def flows(_query: Mapping[str, Sequence[str]], busy: bool) -> object:
        data = (
            [
                _ntopng_flow(
                    now, 9001, ("192.168.1.41", 51514), ("203.0.113.9", 443), "TLS", "11.2 K"
                ),
                _ntopng_flow(
                    now, 9002, ("192.168.1.20", 40222), ("198.51.100.30", 8443), "TLS", "320"
                ),
                _ntopng_flow(now, 9003, ("192.168.1.20", 53311), ("192.168.1.1", 53), "DNS", "0"),
            ]
            if busy
            else []
        )
        return {"perPage": 100, "currentPage": 1, "totalRows": len(data), "data": data}

    def records(found: list[dict[str, object]]) -> NtopngExtra:
        def listed(query: Mapping[str, Sequence[str]], busy: bool) -> object:
            return _ntopng_records(query, found if busy else [])

        return listed

    def counters(found: list[dict[str, object]]) -> NtopngExtra:
        return lambda _query, busy: found if busy else []

    return {
        "/lua/rest/v2/get/interface/l7/stats.lua": interface_protocols,
        "/lua/rest/v2/get/host/l7/stats.lua": host_protocols,
        "/lua/rest/v2/get/flow/active.lua": flows,
        "/lua/rest/v2/get/host/data.lua": lambda query, busy: (
            details.get(host_of(query)) if busy else None
        ),
        "/lua/rest/v2/get/interface/alert/list.lua": records(
            [
                _ntopng_alert(
                    now,
                    3,
                    201,
                    4,
                    "Interface Dropped Packets",
                    subtype={"value": "0", "name": "eth0"},
                )
            ]
        ),
        "/lua/rest/v2/get/network/alert/list.lua": records(
            [
                {
                    **_ntopng_alert(now, 5, 202, 5, "Network SYN Flood"),
                    "name": "192.168.1.0/24",
                    "alias": "LAN",
                }
            ]
        ),
        "/lua/rest/v2/get/mac/alert/list.lua": records(
            [
                {
                    **_ntopng_alert(now, 7, 203, 3, "Device Connection"),
                    "address": {"value": "52:54:00:aa:bb:41", "label": "52:54:00:aa:bb:41"},
                    "name": "laptop",
                }
            ]
        ),
        "/lua/rest/v2/get/system/alert/list.lua": records(
            [_ntopng_alert(now, 9, 204, 3, "Process Restarted")]
        ),
        "/lua/rest/v2/get/alert/severity/counters.lua": counters(
            [
                {
                    "count": 5,
                    "entity_id": 1,
                    "entity_label": "Flow",
                    "alert_id": 7,
                    "name": "Error",
                },
                {
                    "count": 2,
                    "entity_id": 1,
                    "entity_label": "Flow",
                    "alert_id": 9,
                    "name": "Error",
                },
                {
                    "count": 3,
                    "entity_id": 2,
                    "entity_label": "Host",
                    "alert_id": 5,
                    "name": "Warning",
                },
            ]
        ),
        "/lua/rest/v2/get/alert/type/counters.lua": counters(
            [
                {
                    "count": 5,
                    "entity_id": 1,
                    "entity_label": "Flow",
                    "alert_id": 7,
                    "name": "Blacklisted Flow",
                },
                {
                    "count": 3,
                    "entity_id": 2,
                    "entity_label": "Host",
                    "alert_id": 5,
                    "name": "Scan Attacker",
                },
            ]
        ),
    }


def _l7(found: Sequence[tuple[str, int]]) -> list[dict[str, object]]:
    return [
        {"label": label, "value": value, "url": f"/lua/flows_stats.lua?application={label}"}
        for label, value in found
    ]


def _ntopng_flow(
    now: datetime,
    key: int,
    client: tuple[str, int],
    server: tuple[str, int],
    l7: str,
    score: str,
) -> dict[str, object]:
    return {
        "key": str(key),
        "hash_id": str(key - 9000),
        "first_seen": int((now - timedelta(minutes=2)).timestamp()),
        "last_seen": int(now.timestamp()),
        "client": {"name": client[0], "ip": client[0], "port": client[1], "country": ""},
        "server": {"name": server[0], "ip": server[0], "port": server[1], "country": "US"},
        "vlan": 0,
        "protocol": {"l4": "TCP", "l7": l7},
        "duration": 120,
        "bytes": 48_213,
        "thpt": {"pps": 3.5, "bps": 8200.0},
        "breakdown": {"cli2srv": 30, "srv2cli": 70},
        "score": score,
    }


def _ntopng_records(
    query: Mapping[str, Sequence[str]], alerts: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    """What an alert list answers in ``rsp``, for the alerts the time asked for holds."""
    begin, end = (int(query.get(key, ["0"])[0]) for key in ("epoch_begin", "epoch_end"))
    found = sorted(
        (alert for alert in alerts if begin <= _ntopng_began(alert) <= end),
        key=_ntopng_began,
        reverse=True,
    )
    return {"records": found[: int(query.get("length", ["100"])[0])], "stats": {}}


def crowdsec(api_key: str, decisions: Sequence[Mapping[str, object]] = ()) -> Handler:
    """CrowdSec's local API, with a bouncer's key. A question about one address has no decisions
    to give. One that names the origins it wants is answered with the decisions of those origins,
    as the real API does, and ``null`` when there are none."""

    def handle(seen: Seen) -> Answer:
        if seen.path != "/v1/decisions":
            return _json({"message": "not found"}, 404)
        if seen.headers.get("x-api-key") != api_key:
            return _json({"message": "access forbidden"}, 403)
        origins = parse_qs(urlsplit(seen.target).query).get("origins")
        if origins:
            wanted = origins[0].split(",")
            chosen = [item for item in decisions if item.get("origin") in wanted]
            if chosen:
                return _json(chosen)
        return Answer(body="null", headers={"Content-Type": "application/json"})

    return handle


def sample_crowdsec_decisions() -> list[dict[str, object]]:
    """Five decisions in force, in the form CrowdSec's local API reports them: a scenario that
    fired here banned an address, a ban by hand of a whole range, a captcha for another address
    (the remedy is not always a ban), a ban from the community blocklist, which is not about this
    network, and an address banned by an import from a file."""
    return [
        {
            "id": 101,
            "origin": "crowdsec",
            "type": "ban",
            "scope": "Ip",
            "value": "198.51.100.7",
            "duration": "3h59m12s",
            "scenario": "crowdsecurity/ssh-bf",
            "simulated": False,
        },
        {
            "id": 102,
            "origin": "cscli",
            "type": "ban",
            "scope": "Range",
            "value": "203.0.113.0/24",
            "duration": "23h58m1s",
            "scenario": "manual 'ban' from 'localhost'",
            "simulated": False,
        },
        {
            "id": 103,
            "origin": "crowdsec",
            "type": "captcha",
            "scope": "Ip",
            "value": "192.0.2.77",
            "duration": "1h2m3s",
            "scenario": "crowdsecurity/http-crawl-non_statics",
            "simulated": False,
        },
        {
            "id": 104,
            "origin": "CAPI",
            "type": "ban",
            "scope": "Ip",
            "value": "192.0.2.99",
            "duration": "142h3m",
            "scenario": "crowdsecurity/http-probing",
            "simulated": False,
        },
        {
            "id": 105,
            "origin": "cscli-import",
            "type": "ban",
            "scope": "Ip",
            "value": "192.0.2.150",
            "duration": "167h59m",
            "scenario": "imported from a file",
            "simulated": False,
        },
    ]


def sample_crowdsec_plugin_decisions() -> list[dict[str, object]]:
    """Four decisions in force on the CrowdSec plugin of OPNsense, in the form its API gives
    them: a scenario that fired here banned an address (the one the standalone CrowdSec sample
    bans too, so one attacker seen both ways is one event), a ban by hand of a range, a ban from
    the community blocklist, which is not about this network, and one that has run out."""
    return [
        {
            "id": "101",
            "source": "crowdsec",
            "scope_value": "Ip:198.51.100.7",
            "reason": "crowdsecurity/ssh-bf",
            "action": "ban",
            "country": "DE",
            "as": "Example Hosting GmbH",
            "events_count": 6,
            "expiration": "3h59m12s",
            "alert_id": "11",
        },
        {
            "id": "112",
            "source": "cscli",
            "scope_value": "Range:203.0.113.0/24",
            "reason": "manual 'ban' from 'localhost'",
            "action": "ban",
            "country": "",
            "as": "",
            "events_count": 1,
            "expiration": "23h58m1s",
            "alert_id": "12",
        },
        {
            "id": "113",
            "source": "CAPI",
            "scope_value": "Ip:192.0.2.99",
            "reason": "crowdsecurity/http-probing",
            "action": "ban",
            "country": "NL",
            "as": "Example Cloud B.V.",
            "events_count": 1,
            "expiration": "142h3m",
            "alert_id": "13",
        },
        {
            "id": "114",
            "source": "crowdsec",
            "scope_value": "Ip:2001:db8::7",
            "reason": "crowdsecurity/ssh-bf",
            "action": "ban",
            "country": "US",
            "as": "Example Networks",
            "events_count": 6,
            "expiration": "-5m2s",
            "alert_id": "14",
        },
    ]


def sample_crowdsec_plugin_alerts() -> list[dict[str, object]]:
    """Two alerts of the CrowdSec plugin of OPNsense from the last ten minutes, newest first: a
    scenario that banned the address, and one that only noticed it."""
    now = datetime.now(UTC)
    return [
        {
            "id": "11",
            "value": "Ip:198.51.100.7",
            "reason": "crowdsecurity/ssh-bf",
            "country": "DE",
            "as": "Example Hosting GmbH",
            "decisions": "ban:1",
            "created": f"{now - timedelta(minutes=3):%Y-%m-%dT%H:%M:%SZ}",
        },
        {
            "id": "15",
            "value": "Ip:192.0.2.77",
            "reason": "crowdsecurity/http-crawl-non_statics",
            "country": "FR",
            "as": "Example Telecom",
            "decisions": "",
            "created": f"{now - timedelta(minutes=8):%Y-%m-%dT%H:%M:%SZ}",
        },
    ]


def _opnsense_time(zone: timedelta) -> str:
    """The time as OPNsense shows it, which is PHP's ``D M j G:i:s T Y``, in a time zone that is
    ``zone`` ahead of UTC."""
    now = datetime.now(UTC) + zone
    return f"{now:%a %b} {now.day} {now.hour}:{now:%M:%S} XYZ {now:%Y}"


# What the sample firewall log holds: the action, interface, protocol, source address and port,
# destination address and port, and the description of the rule.
_SAMPLE_LINES = (
    ("block", "igb0", "tcp", "198.51.100.7", "51514", "192.0.2.10", "443", "Default deny"),
    ("pass", "igb1", "udp", "192.0.2.20", "40000", "192.0.2.1", "53", "Allow DNS"),
    ("pass", "igb1", "tcp", "192.0.2.21", "40001", "203.0.113.9", "443", "Allow web"),
)


def sample_firewall_log() -> list[dict[str, str]]:
    """Three lines of an OPNsense firewall log from the last half a minute, newest first, in the
    form its API answers with: a block of traffic from outside, then two passes."""
    now = datetime.now(UTC)
    log: list[dict[str, str]] = []
    for number, line in enumerate(_SAMPLE_LINES):
        action, interface, protocol, source, source_port, destination, destination_port, label = (
            line
        )
        log.append(
            {
                "__timestamp__": f"{now - timedelta(seconds=5 * (number + 1)):%Y-%m-%dT%H:%M:%S}",
                "__host__": "fw.home.arpa",
                "__digest__": f"{number:032x}",
                "rid": f"{number:032x}",
                "rulenr": str(number + 1),
                "interface": interface,
                "action": action,
                "dir": "in",
                "ipversion": "4",
                "protonum": "6" if protocol == "tcp" else "17",
                "protoname": protocol,
                "src": source,
                "srcport": source_port,
                "dst": destination,
                "dstport": destination_port,
                "label": label,
            }
        )
    return log


def sample_suricata_alerts() -> list[dict[str, object]]:
    """Two alerts of OPNsense's intrusion detection from the last minute, newest first, in the
    form its API gives them: Suricata's own record with the signature, its number and what was
    done flattened onto it."""
    now = datetime.now(UTC)
    alerts: list[dict[str, object]] = []
    for number, (signature, sid, action, source) in enumerate(
        (
            ("ET SCAN Potential SSH Scan", 2001219, "allowed", "198.51.100.7"),
            ("ET MALWARE Known Bad Checkin", 2024897, "blocked", "203.0.113.50"),
        )
    ):
        moment = now - timedelta(seconds=20 * (number + 1))
        alerts.append(
            {
                "timestamp": f"{moment:%Y-%m-%dT%H:%M:%S.%f}+0000",
                "flow_id": 1000000000000000 + number,
                "in_iface": "igb0",
                "event_type": "alert",
                "src_ip": source,
                "src_port": 51000 + number,
                "dest_ip": "192.0.2.10",
                "dest_port": 22,
                "proto": "TCP",
                "alert": signature,
                "alert_sid": sid,
                "alert_action": action,
                "payload": "c2VjcmV0",
                "filepos": 4096 * (number + 1),
                "fileid": "",
            }
        )
    return alerts


def sample_system_time() -> dict[str, str]:
    """What OPNsense's dashboard says about the time: how long it has been up, its load averages
    and its clock."""
    return {"uptime": "1 day, 02:03:04", "loadavg": "0.31, 0.30, 0.27", "datetime": ""}


def sample_system_resources() -> dict[str, object]:
    """The memory of a firewall with 8 GiB, three quarters of a gigabyte of it in use."""
    return {"memory": {"total": 8589934592, "used": 805306368, "total_frmt": "8192"}}


def sample_system_disk() -> dict[str, object]:
    """The disk of a firewall with a 120 GB disk, 15% full, and the file systems that aren't on
    it."""
    return {
        "devices": [
            {
                "device": "/dev/gpt/rootfs",
                "type": "ufs",
                "total_bytes": 120_000_000_000,
                "used_bytes": 18_000_000_000,
                "available_bytes": 102_000_000_000,
                "used_pct": 15,
                "mountpoint": "/",
            },
            {"device": "devfs", "type": "devfs", "used_pct": 0, "mountpoint": "/dev"},
        ]
    }


def sample_activity() -> dict[str, object]:
    """What ``top`` says about a firewall that is 4% busy."""
    return {
        "headers": [
            "last pid: 4242;  load averages:  0.31,  0.30,  0.27  up 1+02:03:04    12:00:00",
            "52 threads:   2 running, 50 sleeping",
            "CPU:  2.1% user,  0.0% nice,  1.4% system,  0.5% interrupt, 96.0% idle",
            "Mem: 64M Active, 410M Inact, 805M Wired, 7G Free",
        ],
        "details": [],
    }


def sample_interface_statistics() -> dict[str, object]:
    """The counters of the two interfaces of a firewall, each listed for itself and for its
    address, and of its loopback, which isn't kept."""
    link = {"flags": "0x8843", "mtu": 1500, "network": "<Link#1>"}
    return {
        "statistics": {
            "[WAN] (igb0) / 00:00:5e:00:53:01": {
                **link,
                "name": "igb0",
                "address": "00:00:5e:00:53:01",
                "received-packets": 1_200_000,
                "received-errors": 0,
                "dropped-packets": 3,
                "received-bytes": 900_000_000,
                "sent-packets": 800_000,
                "send-errors": 1,
                "sent-bytes": 120_000_000,
                "collisions": 0,
            },
            "[WAN] (igb0) / 203.0.113.0/24": {
                "name": "igb0",
                "network": "203.0.113.0/24",
                "address": "203.0.113.2",
                "received-packets": 1_100_000,
                "received-bytes": 850_000_000,
                "sent-packets": 700_000,
                "sent-bytes": 100_000_000,
            },
            "[LAN] (igb1) / 00:00:5e:00:53:02": {
                **link,
                "name": "igb1",
                "address": "00:00:5e:00:53:02",
                "received-packets": 700_000,
                "received-errors": 0,
                "dropped-packets": 0,
                "received-bytes": 100_000_000,
                "sent-packets": 1_100_000,
                "send-errors": 0,
                "sent-bytes": 880_000_000,
                "collisions": 0,
            },
            "[lo0] / lo0": {
                "name": "lo0",
                "network": "<Link#3>",
                "address": "lo0",
                "received-bytes": 5_000,
                "sent-bytes": 5_000,
            },
        }
    }


def sample_gateways() -> dict[str, object]:
    """A firewall with one gateway, which is up and answers in a few milliseconds."""
    return {
        "items": [
            {
                "name": "WAN_DHCP",
                "address": "203.0.113.1",
                "status": "none",
                "status_translated": "Online",
                "loss": "0.0 %",
                "delay": "4.2 ms",
                "stddev": "0.6 ms",
                "monitor": "203.0.113.1",
            }
        ],
        "status": "ok",
    }


def sample_arp_table() -> list[dict[str, object]]:
    """The ARP table of a firewall with a laptop (whose address FreeBSD writes without its leading
    zeros), a phone, an address that stopped answering, and its own address, which is permanent."""
    return [
        {
            "mac": "0:11:22:a:b:c",
            "ip": "192.168.1.20",
            "intf": "igb1",
            "intf_description": "LAN",
            "expired": False,
            "expires": 1176,
            "permanent": False,
            "type": "ethernet",
            "manufacturer": "Example Devices Inc.",
            "hostname": "?",
        },
        {
            "mac": "ac:de:48:00:00:02",
            "ip": "192.168.1.21",
            "intf": "igb1",
            "intf_description": "LAN",
            "expired": False,
            "expires": 640,
            "permanent": False,
            "type": "ethernet",
            "manufacturer": "",
            "hostname": "phone.lan",
        },
        {
            "mac": "ac:de:48:00:00:03",
            "ip": "192.168.1.22",
            "intf": "igb1",
            "intf_description": "LAN",
            "expired": True,
            "expires": 0,
            "permanent": False,
            "type": "ethernet",
            "manufacturer": "",
            "hostname": "?",
        },
        {
            "mac": "ac:de:48:00:00:01",
            "ip": "192.168.1.1",
            "intf": "igb1",
            "intf_description": "LAN",
            "expired": False,
            "expires": -1,
            "permanent": True,
            "type": "ethernet",
            "manufacturer": "",
            "hostname": "?",
        },
    ]


def sample_dnsmasq_leases() -> list[dict[str, object]]:
    """Two leases of Dnsmasq: the laptop of the ARP table, which has a name, and a printer that
    has none; and one of an IPv6 client that gave no hardware address."""
    return [
        {
            "address": "192.168.1.20",
            "hwaddr": "00:11:22:0a:0b:0c",
            "hostname": "laptop",
            "mac_info": "Example Devices Inc.",
            "expire": 1_900_000_000,
            "if": "igb1",
            "if_name": "lan",
            "client_id": "01:00:11:22:0a:0b:0c",
            "iaid": "",
            "is_reserved": [],
            "lease_type": "dynamic",
        },
        {
            "address": "192.168.1.30",
            "hwaddr": "f0:ad:4e:00:00:01",
            "hostname": "*",
            "mac_info": "Example Printers Ltd.",
            "expire": 1_900_000_000,
            "if": "igb1",
            "if_name": "lan",
            "client_id": "*",
            "iaid": "",
            "is_reserved": [],
            "lease_type": "dynamic",
        },
        {
            "address": "fd00::1234",
            "hwaddr": "",
            "hostname": "*",
            "mac_info": "",
            "expire": 1_900_000_000,
            "if": "igb1",
            "if_name": "lan",
            "client_id": "00:02:00:00:ab:11:22:33",
            "iaid": "1234",
            "is_reserved": [],
            "lease_type": "dynamic",
        },
    ]


def sample_kea_leases() -> list[dict[str, object]]:
    """Two IPv4 leases of Kea: a camera, and one that ran out and waits to be cleared away."""
    return [
        {
            "address": "192.168.1.40",
            "hwaddr": "00:1a:2b:00:00:01",
            "hostname": "camera.lan.",
            "mac_info": "Example Cameras Corp.",
            "state": 0,
            "valid_lifetime": 3600,
            "expire": 1_900_000_000,
            "if": "igb1",
            "if_name": "lan",
            "is_reserved": [],
            "lease_type": "dynamic",
        },
        {
            "address": "192.168.1.41",
            "hwaddr": "00:1a:2b:00:00:02",
            "hostname": "",
            "mac_info": "Example Cameras Corp.",
            "state": 2,
            "valid_lifetime": 3600,
            "expire": 1_800_000_000,
            "if": "igb1",
            "if_name": "lan",
            "is_reserved": [],
            "lease_type": "dynamic",
        },
    ]


def _lease_search(rows: Sequence[Mapping[str, object]]) -> Answer:
    """What a search of leases answers with."""
    return _json({"total": len(rows), "rowCount": len(rows), "current": 1, "rows": list(rows)})


def _rows_asked(body: bytes) -> int:
    """How many rows a search asks for, which OPNsense gives all of (up to 9999) if it isn't
    said."""
    try:
        asked = json.loads(body)["rowCount"]
    except ValueError, KeyError, TypeError:
        return 9999
    return asked if isinstance(asked, int) and asked > 0 else 9999


def _plugin_search(seen: Seen, rows: Sequence[Mapping[str, object]]) -> Answer:
    """A search of a plugin's table, which is a POST: asked any other way, it gives the page
    that it shows when opened, with nothing in it."""
    if seen.method != "POST":
        return _json({"total": 0, "rowCount": 0, "current": 1, "rows": []})
    shown = list(rows)[: _rows_asked(seen.body)]
    return _json({"total": len(rows), "rowCount": len(shown), "current": 1, "rows": shown})


def opnsense(
    api_key: str,
    api_secret: str,
    services: Collection[str],
    *,
    stopped: Collection[str] = (),
    firewall_log: Sequence[Mapping[str, str]] = (),
    suricata_alerts: Sequence[Mapping[str, object]] = (),
    arp_table: Sequence[Mapping[str, object]] = (),
    dnsmasq_leases: Sequence[Mapping[str, object]] = (),
    kea_leases: Sequence[Mapping[str, object]] = (),
    crowdsec_decisions: Sequence[Mapping[str, object]] = (),
    crowdsec_alerts: Sequence[Mapping[str, object]] = (),
    zone: timedelta = timedelta(0),
) -> Handler:
    """OPNsense's API with one key and secret. The services named are installed and running, the
    ``stopped`` ones are installed and say they are stopped, and the others answer 404, as a plugin
    that isn't installed does. It has a clock in a time zone that
    is ``zone`` ahead of UTC, the lines given in its firewall log, newest first, the entries
    given in its ARP table and, if Suricata, Dnsmasq, Kea or CrowdSec is installed, its alerts,
    leases, or the alerts and decisions of the plugin."""
    expected = _basic(api_key, api_secret)
    paths = {module.path: module.key for module in OPNSENSE_MODULES if module.path}

    def handle(seen: Seen) -> Answer:
        if seen.headers.get("authorization") != expected:
            return _json({"status": 401, "message": "Authentication Failed"}, 401)
        if seen.path == "/api/diagnostics/system/system_information":
            return _json({"name": "fw.home.arpa", "versions": ["OPNsense 25.7.1-amd64"]})
        if seen.path == "/api/diagnostics/system/system_time":
            return _json({**sample_system_time(), "datetime": _opnsense_time(zone)})
        if seen.path == "/api/diagnostics/system/system_resources":
            return _json(sample_system_resources())
        if seen.path == "/api/diagnostics/system/system_disk":
            return _json(sample_system_disk())
        if seen.path == "/api/diagnostics/activity/get_activity":
            return _json(sample_activity())
        if seen.path == "/api/diagnostics/interface/get_interface_statistics":
            return _json(sample_interface_statistics())
        if seen.path == "/api/routes/gateway/status":
            return _json(sample_gateways())
        if seen.path == "/api/diagnostics/interface/get_arp":
            return _json(list(arp_table))
        if seen.path == "/api/dnsmasq/leases/search" and "dnsmasq" in services:
            return _lease_search(dnsmasq_leases)
        if seen.path == "/api/kea/leases4/search" and "kea" in services:
            return _lease_search(kea_leases)
        if seen.path == "/api/diagnostics/firewall/log":
            limit = parse_qs(urlsplit(seen.target).query).get("limit", ["0"])[0]
            return _json(list(firewall_log)[: int(limit) or None])
        if seen.path == "/api/ids/service/query_alerts" and "suricata" in services:
            # A search is a POST: asked any other way, OPNsense answers with an empty list.
            if seen.method != "POST":
                return _json([])
            rows = list(suricata_alerts)[: _rows_asked(seen.body)]
            return _json({"filters": {}, "rows": rows, "rowCount": len(rows), "current": 1})
        if seen.path == "/api/crowdsec/decisions/search" and "crowdsec" in services:
            return _plugin_search(seen, crowdsec_decisions)
        if seen.path == "/api/crowdsec/alerts/search" and "crowdsec" in services:
            return _plugin_search(seen, crowdsec_alerts)
        if paths.get(seen.path) in services:
            return _json({"status": "running"})
        if paths.get(seen.path) in stopped:
            return _json({"status": "stopped"})
        return _json({"status": 404, "message": "Not found"}, 404)

    return handle


def zenarmor(api_key: str) -> Handler:
    """Zenarmor's API, with its key as the user name of basic authentication and no password."""
    expected = _basic(api_key, "")

    def handle(seen: Seen) -> Answer:
        if seen.path != "/policies" or seen.headers.get("authorization") != expected:
            return _json({"message": "Unauthorized"}, 401)
        return _json({"policies": []})

    return handle


def _schema_properties(asked: Mapping[str, Any]) -> dict[str, Any]:
    """The properties of the JSON schema a request asks the answer to follow, if it asks."""
    config = cast("dict[str, Any]", asked.get("output_config") or {})
    schema = cast(
        "dict[str, Any]", cast("dict[str, Any]", config.get("format") or {}).get("schema")
    )
    return cast("dict[str, Any]", (schema or {}).get("properties") or {})


def _prompt_of(asked: Mapping[str, Any]) -> str:
    messages = cast("list[dict[str, Any]]", asked.get("messages") or [])
    return str(messages[0].get("content", "")) if messages else ""


def _reading_of_an_incident(asked: Mapping[str, Any]) -> str | None:
    """What an analyst would answer to a request for a reading of an incident (one that asks for
    a JSON schema with a ``classification``), naming the device by the stand-in the prompt used."""
    if "classification" not in _schema_properties(asked):
        return None
    found = re.search(r"HOST_\d+", _prompt_of(asked))
    device = found.group(0) if found else "A device"
    return json.dumps(
        {
            "classification": "probe",
            "confidence": 90,
            "headline": "An address on the internet scanned one device and got nowhere",
            "story": f"It tried the ports of {device} one after another. Nothing answered, and "
            "nothing on your network talked back to it.",
            "checks": ["Make sure the ports it touched are not open to the internet"],
            "observations": [
                "The address tried one port after another and was answered by none of them."
            ],
            "verdict": "low_priority",
            "verdict_reason": "Routine scanning that never got anywhere.",
        }
    )


def _judgement_of_families(asked: Mapping[str, Any]) -> str | None:
    """What an analyst would answer to a request to judge families of incidents (one that asks for
    a JSON schema with ``families``): each is routine scanning, which the prompt numbers F1, F2."""
    if "families" not in _schema_properties(asked):
        return None
    numbers = re.findall(r"^(F\d+):", _prompt_of(asked), re.MULTILINE)
    return json.dumps(
        {
            "families": [
                {
                    "id": number,
                    "classification": "probe",
                    "confidence": 92,
                    "reason": "Internet scanners looking for open ports; nothing answered.",
                }
                for number in numbers
            ]
        }
    )


def _lookup(tool: str, name: str | None = None) -> dict[str, Any]:
    return {"tool": tool, "id": None, "name": name, "hours": None, "limit": None}


def answer_to_a_walkthrough_in_the_chat(prompt: str, question: str) -> str | None:
    """The assistant's answer to a request to go through the incidents nobody has judged: a batch
    of two is looked up, and each of the two is suggested a change: the first a verdict with why,
    the second to be dismissed."""
    if "walk me through" not in question and "next five" not in question:
        return None
    if '<data label="unclassified incidents' not in prompt:
        return json.dumps(
            {
                "lookups": [{**_lookup("unclassified_incidents"), "limit": 2}],
                "answer": "",
                "cites": [],
                "actions": [],
            }
        )
    numbers = list(dict.fromkeys(re.findall(r"\[incident (\w+)\]", prompt)))[:2]
    if not numbers:
        return json.dumps(
            {"lookups": [], "answer": "Nothing is waiting.", "cites": [], "actions": []}
        )
    names = [f"incident {number}" for number in numbers]
    actions: list[dict[str, Any]] = [
        {
            "kind": "verdict",
            "target": names[0],
            "value": "not_suspicious",
            "note": "A scanner that never got in.",
            "also": [],
        },
        *(
            {"kind": "status", "target": name, "value": "dismissed", "note": None, "also": []}
            for name in names[1:]
        ),
    ]
    return json.dumps(
        {
            "lookups": [],
            "answer": f"Here are {len(names)} of them, and what I would do.",
            "cites": names,
            "actions": actions,
        }
    )


def answer_to_a_change_in_the_chat(prompt: str, question: str) -> str | None:
    """The assistant's answer to a request to change incidents, after a look at the open ones: to
    dismiss them says so for all it was shown, as one suggestion naming the others, and to say a
    printer is fine gives a verdict on the first, with why."""
    if "dismiss" not in question and "printer" not in question:
        return None
    if '<data label="open incidents' not in prompt:
        return json.dumps(
            {
                "lookups": [_lookup("open_incidents")],
                "answer": "",
                "cites": [],
                "actions": [],
            }
        )
    numbers = list(dict.fromkeys(re.findall(r"\[incident (\w+)\]", prompt)))
    if not numbers:
        return json.dumps(
            {"lookups": [], "answer": "There is nothing open.", "cites": [], "actions": []}
        )
    names = [f"incident {number}" for number in numbers]
    if "dismiss" in question:
        action: dict[str, Any] = {
            "kind": "status",
            "target": names[0],
            "value": "dismissed",
            "note": None,
            "also": names[1:],
        }
        answer = "These look like background noise, so I would dismiss them."
    else:
        action = {
            "kind": "verdict",
            "target": names[0],
            "value": "not_suspicious",
            "note": "Your printer, which does this every day.",
            "also": [],
        }
        answer = f"That fits {names[0]}, so I would call it not suspicious."
    return json.dumps({"lookups": [], "answer": answer, "cites": names[:1], "actions": [action]})


def _answer_of_the_assistant(asked: Mapping[str, Any]) -> str | None:
    """What the assistant would answer in the chat (a request for a JSON schema with ``lookups``):
    a question about what needs attention is answered after a look at the open incidents, one
    about the integrations after a look at them, one about the storage after a look at the nas,
    and any other straight away."""
    if "lookups" not in _schema_properties(asked):
        return None
    prompt = _prompt_of(asked)
    question = prompt.rsplit("The owner asks:", 1)[-1].lower()
    walking = answer_to_a_walkthrough_in_the_chat(prompt, question)
    if walking is not None:
        return walking
    changing = answer_to_a_change_in_the_chat(prompt, question)
    if changing is not None:
        return changing
    for words, tool, kind, name in (
        ("attention", "open_incidents", "incident", None),
        ("integration", "integrations", "integration", None),
        ("storage", "device", "device", "nas"),
    ):
        if words not in question:
            continue
        if f'<data label="{tool.replace("_", " ")}' not in prompt:
            return json.dumps(
                {"lookups": [_lookup(tool, name)], "answer": "", "cites": [], "actions": []}
            )
        found = re.search(rf"\[{kind} (\w+)\]", prompt)
        answer = (
            f"Start with {kind} {found.group(1)}: it is the one that needs you most."
            if found
            else "Nothing needs your attention right now."
        )
        cites = [f"{kind} {found.group(1)}"] if found else []
        # What it suggests of an incident it found: to open it, and to start on it.
        actions: list[dict[str, Any]] = (
            [
                {"kind": "open", "target": cites[0], "value": None, "note": None, "also": []},
                {
                    "kind": "status",
                    "target": cites[0],
                    "value": "investigating",
                    "note": None,
                    "also": [],
                },
            ]
            if kind == "incident" and found
            else []
        )
        return json.dumps({"lookups": [], "answer": answer, "cites": cites, "actions": actions})
    return json.dumps(
        {"lookups": [], "answer": "All quiet on the home network.", "cites": [], "actions": []}
    )


def _answer_of_an_agent(asked: Mapping[str, Any]) -> str | None:
    """What an agent's model would answer (a request for a JSON schema with ``findings``): a report
    that names the first incident it was shown, or one that says there was nothing to report. An
    agent that may hand work on asks the incident investigator to look at it, and one that plans
    steps plans one for it."""
    properties = _schema_properties(asked)
    if "findings" not in properties:
        return None
    found = re.search(r"\[incident (\w+)\]", _prompt_of(asked))
    if found is None:
        return json.dumps(
            {
                "summary": "Nothing needs your attention.",
                "findings": [],
                "lookups": [],
                **({"handoffs": []} if "handoffs" in properties else {}),
                **({"plan": []} if "plan" in properties else {}),
            }
        )
    cite = f"incident {found.group(1)}"
    report: dict[str, Any] = {
        "summary": f"Start with {cite}: it is the one that needs you most.",
        "findings": [
            {
                "severity": "high",
                "title": f"{cite.capitalize()} needs a look",
                "detail": "Two programs saw it, and it reached a device that answered.",
                "cites": [cite],
                "action": "Check the device it reached and change its password.",
                "confidence": "high",
                "evidence": ["Two programs reported it.", "The device answered the scan."],
                "verify": "Open the device's page and look at what it was doing then.",
                "benign": "You were scanning your own network.",
            }
        ],
        "lookups": [],
    }
    if "handoffs" in properties:
        report["handoffs"] = [
            {
                "kind": "incident_investigator",
                "subject": cite,
                "reason": "It reached a device that answered, which needs a closer look.",
            }
        ]
    if "plan" in properties:
        report["plan"] = [
            {
                "title": "Change the password of the device it reached",
                "detail": "Open the device's settings and set a new password.",
                "risk": "Anything signed in with the old password is signed out.",
                "cites": [cite],
            }
        ]
    return json.dumps(report)


def anthropic(api_key: str, models: Collection[str] = ()) -> Handler:
    """Anthropic's Messages API: a key (the SDK sends it as a bearer token, and ``x-api-key`` is
    taken too), a version header, and an answer of one text block with the tokens counted in
    ``usage``. Asked for a reading of an incident, it gives one. ``/v1/models`` lists ``models``."""

    def handle(seen: Seen) -> Answer:
        signed = api_key in (
            seen.headers.get("x-api-key"),
            seen.headers.get("authorization", "").removeprefix("Bearer "),
        )
        if not signed or "anthropic-version" not in seen.headers:
            return _json({"type": "error", "error": {"type": "authentication_error"}}, 401)
        if seen.path.split("?")[0] == "/v1/models" and seen.method == "GET":
            ids = sorted(models)
            return _json(
                {
                    "data": [
                        {
                            "type": "model",
                            "id": name,
                            "display_name": name,
                            "created_at": "2026-10-01T00:00:00Z",
                        }
                        for name in ids
                    ],
                    "has_more": False,
                    "first_id": ids[0] if ids else None,
                    "last_id": ids[-1] if ids else None,
                }
            )
        if seen.path != "/v1/messages" or seen.method != "POST":
            return _json({"type": "error", "error": {"type": "not_found_error"}}, 404)
        asked = json.loads(seen.body)
        if asked.get("model") not in models or not isinstance(asked.get("max_tokens"), int):
            return _json({"type": "error", "error": {"type": "not_found_error"}}, 404)
        reading = (
            _reading_of_an_incident(asked)
            or _judgement_of_families(asked)
            or _answer_of_an_agent(asked)
            or _answer_of_the_assistant(asked)
        )
        stop = "end_turn" if reading else "max_tokens"
        if asked.get("stream"):
            return _events(
                (
                    "message_start",
                    {"type": "message_start", "message": {"usage": {"input_tokens": 14}}},
                ),
                ("ping", {"type": "ping"}),
                *(
                    (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": piece},
                        },
                    )
                    for piece in _pieces(reading or "OK")
                ),
                (
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": stop},
                        "usage": {"output_tokens": 120 if reading else 1},
                    },
                ),
                ("message_stop", {"type": "message_stop"}),
            )
        return _json(
            {
                "id": "msg_stand_in",
                "type": "message",
                "role": "assistant",
                "model": asked["model"],
                "content": [{"type": "text", "text": reading or "OK"}],
                "stop_reason": stop,
                "usage": {"input_tokens": 14, "output_tokens": 120 if reading else 1},
            }
        )

    return handle


def openai(api_key: str, models: Collection[str] = ()) -> Handler:
    """OpenAI's Responses API (and ``/v1/models``, which lists ``models``): a bearer key, at least
    16 output tokens asked for, no reasoning effort "none" for the models that can't do without, and
    an answer that says how it ended with the tokens counted in ``usage``."""

    def handle(seen: Seen) -> Answer:
        if seen.headers.get("authorization") != f"Bearer {api_key}":
            return _json(
                {"error": {"type": "invalid_request_error", "code": "invalid_api_key"}}, 401
            )
        if seen.path == "/v1/models" and seen.method == "GET":
            return _json(
                {
                    "object": "list",
                    "data": [
                        {
                            "id": name,
                            "object": "model",
                            "created": 1_790_000_000,
                            "owned_by": "openai",
                        }
                        for name in sorted(models)
                    ],
                }
            )
        if seen.path != "/v1/responses" or seen.method != "POST":
            return _json({"error": {"type": "invalid_request_error"}}, 404)
        asked = json.loads(seen.body)
        limit = asked.get("max_output_tokens")
        if asked.get("model") not in models or not isinstance(limit, int) or limit < 16:
            return _json({"error": {"type": "invalid_request_error"}}, 400)
        # Astra and Sol always think, and are refused when asked not to.
        reasoning = cast("dict[str, object]", asked.get("reasoning") or {})
        if reasoning.get("effort") == "none" and asked["model"] in {"gpt-6-astra", "gpt-6.1-sol"}:
            return _json({"error": {"type": "invalid_request_error"}}, 400)
        response = {
            "id": "resp_stand_in",
            "object": "response",
            "status": "completed",
            "model": asked["model"],
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "OK"}],
                }
            ],
            "usage": {"input_tokens": 16, "output_tokens": 2, "total_tokens": 18},
        }
        if asked.get("stream"):
            return _events(
                ("response.created", {"type": "response.created", "response": {}}),
                (
                    "response.output_text.delta",
                    {"type": "response.output_text.delta", "delta": "OK"},
                ),
                ("response.completed", {"type": "response.completed", "response": response}),
            )
        return _json(response)

    return handle


def discord(webhook: str) -> Handler:
    """Discord's Execute Webhook: ``POST /api/webhooks/{id}/{token}`` (the version in the path is
    optional) with a JSON message of at least some ``content`` or ``embeds`` answers 204 No
    Content, or, with ``?wait=true``, 200 with the message it made (which has an ``id``). Edit
    Webhook Message, ``PATCH`` of that message's path, answers 200 with the new message, or 404 with
    code 10008 (Unknown Message) for one that was never made. ``webhook`` is the ``id/token`` it
    knows; any other is Unknown Webhook (404). A request without the User-Agent Discord asks for is
    refused (403), as it may be blocked."""
    known = f"/api/webhooks/{webhook}"
    made: dict[str, object] = {}

    def handle(seen: Seen) -> Answer:
        path = re.sub(r"^/api/v\d+/", "/api/", seen.path.partition("?")[0])
        if seen.method not in ("POST", "PATCH") or not path.startswith("/api/webhooks/"):
            return _json({"message": "404: Not Found", "code": 0}, 404)
        if not seen.headers.get("user-agent", "").startswith("DiscordBot ("):
            return _json(
                {"message": "You are being blocked from accessing our API", "code": 0}, 403
            )
        if not (path == known or path.startswith(known + "/")):
            return _json({"message": "Unknown Webhook", "code": 10015}, 404)
        posting = seen.method == "POST" and path == known
        editing = seen.method == "PATCH" and path.startswith(known + "/messages/")
        if not (posting or editing):
            return _json({"message": "404: Not Found", "code": 0}, 404)
        try:
            asked = json.loads(seen.body)
        except ValueError:
            return _json({"message": "The request body contains invalid JSON.", "code": 50109}, 400)
        message: Mapping[str, object] = (
            cast("Mapping[str, object]", asked) if isinstance(asked, dict) else {}
        )
        if editing:
            name = path.rsplit("/", 1)[1]
            if name not in made:
                return _json({"message": "Unknown Message", "code": 10008}, 404)
            made[name] = message
            return _json({"id": name, **message})
        if not (message.get("content") or message.get("embeds")):
            return _json({"message": "Cannot send an empty message", "code": 50006}, 400)
        if "wait=true" not in seen.target.partition("?")[2].split("&"):
            return Answer(status=204)
        name = str(1100000000000000000 + len(made) + 1)
        made[name] = message
        return _json({"id": name, "type": 0, **message})

    return handle


def ollama(
    api_key: str = "",
    models: Collection[str] = (),
    paid: Collection[str] = (),
    load_seconds: float = 0.0,
) -> Handler:
    """Ollama's API: the models it has at ``/api/tags`` and an answer from ``/api/chat``. With a
    key (Ollama's cloud) a bearer key is needed, and without one (an Ollama at home) none is.
    The ``paid`` models are listed but answer 402, as a cloud model does for a plan without it. A
    model's first load takes ``load_seconds``, as one that has to come from disk does."""
    loaded: set[str] = set()

    def handle(seen: Seen) -> Answer:
        if api_key and seen.headers.get("authorization") != f"Bearer {api_key}":
            return _json({"error": "unauthorized"}, 401)
        if seen.path == "/api/tags" and seen.method == "GET":
            return _json(
                {
                    "models": [
                        {
                            "name": name,
                            "model": name,
                            "modified_at": "2026-10-01T12:00:00Z",
                            "size": 4_700_000_000,
                            "details": {
                                "format": "gguf",
                                "family": name.split(":")[0],
                                "parameter_size": "8.0B",
                                "quantization_level": "Q4_K_M",
                            },
                        }
                        for name in sorted(models)
                    ]
                }
            )
        if seen.path == "/api/chat" and seen.method == "POST":
            asked = json.loads(seen.body)
            if asked.get("model") not in models:
                return _json({"error": f"model '{asked.get('model')}' not found"}, 404)
            if asked["model"] in paid:
                return _json({"error": "this model requires a subscription"}, 402)
            if asked.get("messages") == []:
                # A request with no messages only loads the model, which takes ``load_seconds``
                # the first time and nothing after.
                waited = 0.0 if loaded else load_seconds
                loaded.add(asked["model"])
                return Answer(
                    body=json.dumps(
                        {
                            "model": asked["model"],
                            "message": {"role": "assistant", "content": ""},
                            "done": True,
                            "done_reason": "load",
                        }
                    ),
                    headers={"Content-Type": "application/json"},
                    delay=waited,
                )
            last = {
                "model": asked["model"],
                "message": {"role": "assistant", "content": ""},
                "done": True,
                "done_reason": "length",
                "prompt_eval_count": 12,
                "eval_count": 1,
            }
            if asked.get("stream"):
                written = [
                    {
                        "model": asked["model"],
                        "message": {"role": "assistant", "content": "OK"},
                        "done": False,
                    }
                ]
                return Answer(
                    body="".join(f"{json.dumps(line)}\n" for line in [*written, last]),
                    headers={"Content-Type": "application/x-ndjson"},
                )
            return _json({**last, "message": {"role": "assistant", "content": "OK"}})
        return _json({"error": "not found"}, 404)

    return handle


def wazuh(
    username: str,
    password: str,
    alerts: Sequence[Mapping[str, object]] = (),
    agents: Sequence[Mapping[str, object]] = (),
    states: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    findings: Sequence[Mapping[str, object]] | None = None,
) -> Handler:
    """Wazuh's manager API and its indexer in one server, which at home are two on ports of their
    own. Each is told by how a request signs in: the manager gives a token for a user and
    password and then wants it as a bearer, and the indexer wants the user and password on every
    request. It keeps the alerts of ``alerts`` that are newer than the search asks for. ``states``
    are the documents of the ``wazuh-states-*`` indices, by what the index is about
    (``vulnerabilities``, ``system``, ``interfaces``, ``networks``, ``packages`` and ``ports``,
    see ``sample_wazuh_states``), and a search of one answers with up to the ``size`` it asks for,
    of those whose state is among the ``interface.state`` it filters by, if it does.

    It is a Wazuh 4, which refuses its user the findings, unless it is given ``findings``: then it
    is a Wazuh 5, which has those in place of the alerts and refuses the alerts."""
    token = "eyJhbGciOiJFUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhcmVzZ2F0ZSJ9.c3RhbmQtaW4"  # nosec B105: made up
    login = _basic(username, password)

    def handle(seen: Seen) -> Answer:
        credential = seen.headers.get("authorization")
        path = unquote(seen.path)
        if path == "/security/user/authenticate" and seen.method == "POST":
            if credential != login:
                return _json({"title": "Unauthorized", "detail": "Invalid credentials"}, 401)
            return Answer(body=token, headers={"Content-Type": "text/plain"})
        if credential == f"Bearer {token}":
            if path == "/":
                version = "4.9.2" if findings is None else "5.0.0"
                return _json({"data": {"title": "Wazuh App REST API", "api_version": version}})
            if path == "/agents":
                return _wazuh_agents(seen, agents)
            if path == "/security/users/me/policies":
                may = {"agent:read": {"agent:id:*": "allow"}, "rbac_mode": "white"}
                return _json({"data": may, "error": 0})
        elif credential == login:
            if path == "/":
                return _json(
                    {
                        "name": "node-1",
                        "cluster_name": "wazuh-indexer-cluster",
                        "version": {"number": "7.10.2", "distribution": "opensearch"},
                        "tagline": "The OpenSearch Project: https://opensearch.org/",
                    }
                )
            if path == "/wazuh-alerts-*/_search" and seen.method == "POST":
                if findings is not None:
                    return _wazuh_refusal()
                return _wazuh_search(seen, alerts, "timestamp")
            if path == "/wazuh-findings-v5-*/_search" and seen.method == "POST":
                if findings is None:
                    return _wazuh_refusal()
                return _wazuh_search(seen, findings, "@timestamp")
            if seen.method == "POST" and (index := _wazuh_state_index(path)) is not None:
                return _wazuh_states_search(seen, (states or {}).get(index, ()))
        else:
            return _json({"title": "Unauthorized", "detail": "Invalid credentials"}, 401)
        return _json({"title": "Not Found", "detail": "No such resource"}, 404)

    return handle


def _wazuh_state_index(path: str) -> str | None:
    """What a search of ``/wazuh-states-inventory-ports*/_search`` is about (``ports``), or None
    for a path that is not a search of one of the states indices."""
    found = re.fullmatch(
        r"/wazuh-states-(?:inventory-(system|interfaces|networks|packages|ports)\*|"
        r"(vulnerabilities)-\*)/_search",
        path,
    )
    return next((name for name in found.groups() if name), None) if found else None


def _wazuh_states_search(seen: Seen, documents: Sequence[Mapping[str, object]]) -> Answer:
    asked: dict[str, Any] = json.loads(seen.body or b"{}")
    filters = asked.get("query", {}).get("bool", {}).get("filter", [])
    wanted = next((item["terms"]["interface.state"] for item in filters if "terms" in item), None)
    found = [
        document for document in documents if wanted is None or _wazuh_state(document) in wanted
    ]
    return _json(
        {
            "took": 1,
            "timed_out": False,
            "hits": {
                "total": {"value": len(found), "relation": "eq"},
                "max_score": None,
                "hits": [
                    {"_index": "wazuh-states", "_id": str(number), "_source": document}
                    for number, document in enumerate(found[: int(asked.get("size", 10))])
                ],
            },
        }
    )


def _wazuh_state(document: Mapping[str, object]) -> object:
    card = document.get("interface")
    return cast("Mapping[str, object]", card).get("state") if isinstance(card, Mapping) else None


def _wazuh_agents(seen: Seen, agents: Sequence[Mapping[str, object]]) -> Answer:
    query = parse_qs(urlsplit(seen.target).query)
    limit = int(query.get("limit", ["500"])[0])
    selected = query["select"][0].split(",") if "select" in query else None
    items = [
        {key: value for key, value in agent.items() if selected is None or key in selected}
        for agent in agents[:limit]
    ]
    return _json(
        {
            "data": {
                "affected_items": items,
                "total_affected_items": len(agents),
                "total_failed_items": 0,
                "failed_items": [],
            },
            "message": "All selected agents information was returned",
            "error": 0,
        }
    )


def _wazuh_refusal() -> Answer:
    """What the indexer's security plugin answers a user whose role doesn't allow a search."""
    reason = "no permissions for [indices:data/read/search] and User [name=aresgate]"
    return _json({"error": {"type": "security_exception", "reason": reason}, "status": 403}, 403)


def _wazuh_search(seen: Seen, hits: Sequence[Mapping[str, object]], field: str) -> Answer:
    asked: dict[str, Any] = json.loads(seen.body or b"{}")
    bound = asked.get("query", {}).get("range", {}).get(field, {}).get("gte")
    since = datetime.fromisoformat(bound) if bound else datetime.min.replace(tzinfo=UTC)

    def at(hit: Mapping[str, object]) -> datetime:
        return datetime.fromisoformat(str(cast("Mapping[str, object]", hit["_source"])[field]))

    found = sorted((hit for hit in hits if at(hit) >= since), key=at, reverse=True)
    return _json(
        {
            "took": 1,
            "timed_out": False,
            # A pattern that no index matches says so here.
            "_shards": {"total": 1 if hits else 0},
            # As OpenSearch gives it: how many matched, whatever number of them are returned.
            "hits": {
                "total": {"value": len(found), "relation": "eq"},
                "max_score": None,
                "hits": found[: int(asked.get("size", 10))],
            },
        }
    )


def sample_wazuh_alerts(now: datetime) -> list[dict[str, object]]:
    """Five alerts as the indexer holds them, the way Wazuh's manager writes them: a login by a
    user that doesn't exist, the same address trying again until a rule for that fires, a changed
    file, a routine login, and one from two hours ago, which a search of the last half hour
    leaves out."""

    def at(minutes: float) -> str:
        return (now - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.123+0000")

    web = {"id": "001", "name": "web1", "ip": "192.168.1.20"}
    nas = {"id": "004", "name": "nas", "ip": "192.168.1.30"}
    return [
        {
            "_index": "wazuh-alerts-4.x-2026.10.26",
            "_id": "wz-alert-1",
            "_source": {
                "timestamp": at(2),
                "rule": {
                    "id": "5710",
                    "level": 5,
                    "description": "sshd: Attempt to login using a non-existent user",
                    "groups": ["syslog", "sshd", "authentication_failed"],
                },
                "agent": web,
                "manager": {"name": "wazuh-server"},
                "id": "1761473523.482",
                "full_log": "Oct 26 10:12:03 web1 sshd[811]: Invalid user admin from 198.51.100.7",
                "decoder": {"name": "sshd"},
                "data": {"srcip": "198.51.100.7", "srcport": "51514", "srcuser": "admin"},
                "location": "/var/log/auth.log",
            },
        },
        {
            "_index": "wazuh-alerts-4.x-2026.10.26",
            "_id": "wz-alert-2",
            "_source": {
                "timestamp": at(5),
                "rule": {
                    "id": "5712",
                    "level": 10,
                    "description": "sshd: brute force trying to get access to the system.",
                    "groups": ["syslog", "sshd", "authentication_failures"],
                },
                "agent": web,
                "manager": {"name": "wazuh-server"},
                "id": "1761473403.311",
                "full_log": "Oct 26 10:10:03 web1 sshd[811]: Failed password for invalid user",
                "decoder": {"name": "sshd"},
                "data": {"srcip": "198.51.100.7"},
                "location": "/var/log/auth.log",
            },
        },
        {
            "_index": "wazuh-alerts-4.x-2026.10.26",
            "_id": "wz-alert-3",
            "_source": {
                "timestamp": at(9),
                "rule": {
                    "id": "550",
                    "level": 7,
                    "description": "Integrity checksum changed.",
                    "groups": ["ossec", "syscheck", "syscheck_entry_modified"],
                },
                "agent": web,
                "manager": {"name": "wazuh-server"},
                "id": "1761473163.907",
                "syscheck": {"path": "/etc/passwd", "event": "modified"},
                "decoder": {"name": "syscheck_integrity_changed"},
                "location": "syscheck",
            },
        },
        {
            "_index": "wazuh-alerts-4.x-2026.10.26",
            "_id": "wz-alert-4",
            "_source": {
                "timestamp": at(14),
                "rule": {
                    "id": "5501",
                    "level": 3,
                    "description": "PAM: Login session opened.",
                    "groups": ["pam", "syslog", "authentication_success"],
                },
                "agent": nas,
                "manager": {"name": "wazuh-server"},
                "id": "1761472863.201",
                "decoder": {"name": "pam"},
                "data": {"dstuser": "root"},
                "location": "/var/log/auth.log",
            },
        },
        {
            "_index": "wazuh-alerts-4.x-2026.10.26",
            "_id": "wz-alert-5",
            "_source": {
                "timestamp": at(120),
                "rule": {
                    "id": "5710",
                    "level": 5,
                    "description": "sshd: Attempt to login using a non-existent user",
                    "groups": ["syslog", "sshd", "authentication_failed"],
                },
                "agent": web,
                "manager": {"name": "wazuh-server"},
                "id": "1761466323.100",
                "decoder": {"name": "sshd"},
                "data": {"srcip": "203.0.113.50"},
                "location": "/var/log/auth.log",
            },
        },
    ]


def sample_wazuh_findings(now: datetime) -> list[dict[str, object]]:
    """Three findings as a Wazuh 5 indexer holds them, the way the findings data stream's
    template lays them out: a login that failed from the internet, a critical one about a changed
    file, and one from two hours ago, which a search of the last half hour leaves out."""

    def at(minutes: float) -> str:
        return (now - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.889318808Z")

    def finding(
        number: int, minutes: float, rule: Mapping[str, object], **rest: object
    ) -> dict[str, object]:
        return {
            "_index": ".ds-wazuh-findings-v5-system-activity-000001",
            "_id": f"wz-finding-{number}",
            "_source": {
                "@timestamp": at(minutes),
                "wazuh": {
                    "agent": {"id": "001", "name": "web1", "host": {"hostname": "web1"}},
                    "rule": rule,
                    "integration": {"name": "linux", "decoders": ["decoder/sshd/0"]},
                },
                **rest,
            },
        }

    failed_login = {
        "id": "5f0c1a52-9d1e-4a5b-9a7e-1c2d3e4f5a6b",
        "title": "SSH authentication failure",
        "level": "medium",
        "mitre": {
            "technique": {"id": ["T1110"], "name": ["Brute Force"]},
            "tactic": {"id": ["TA0006"], "name": ["Credential Access"]},
        },
        "compliance": {"pci_dss": ["10.2"]},
        "tags": ["attack.credential-access"],
    }
    return [
        finding(
            1,
            2,
            failed_login,
            source={"ip": "198.51.100.7", "port": 51514},
            user={"name": "admin"},
            event={"original": "Invalid user admin from 198.51.100.7", "outcome": "failure"},
        ),
        finding(
            2,
            9,
            {
                "id": "b7a1f0c3-2d4e-4f6a-8b9c-0d1e2f3a4b5c",
                "title": "Password file changed",
                "level": "critical",
            },
            file={"path": "/etc/passwd"},
        ),
        finding(3, 120, failed_login, source={"ip": "203.0.113.50"}),
    ]


def sample_wazuh_agents(now: datetime) -> list[dict[str, object]]:
    """The manager's list of agents: itself (which is always agent 000), two that are reporting,
    a laptop that stopped two hours ago, and a camera gateway that never connected."""

    def heard(minutes: float) -> str:
        return (now - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S+00:00")

    return [
        {"id": "000", "name": "wazuh-server", "ip": "127.0.0.1", "status": "active"},
        {
            "id": "001",
            "name": "web1",
            "ip": "192.168.1.20",
            "status": "active",
            "lastKeepAlive": heard(0.1),
        },
        {
            "id": "002",
            "name": "laptop",
            "ip": "192.168.1.41",
            "status": "disconnected",
            "lastKeepAlive": heard(120),
        },
        {"id": "003", "name": "camera-gw", "ip": "any", "status": "never_connected"},
        {
            "id": "004",
            "name": "nas",
            "ip": "192.168.1.30",
            "status": "active",
            "lastKeepAlive": heard(0.2),
        },
    ]


def sample_wazuh_states() -> dict[str, list[dict[str, object]]]:
    """What two agents report, in the shape of the Wazuh 4.14 indexer's ``wazuh-states-*`` indices:
    a web server with a network card the firewall's ARP table lists too, a bridge that is not the
    machine's own and a loopback, a port that listens and one that doesn't, two packages with a
    flaw each, and a NAS with a port and a package of its own."""

    def about(agent: str, name: str) -> dict[str, object]:
        return {"agent": {"id": agent, "name": name, "version": "v4.14.1"}}

    web, nas = about("001", "web1"), about("004", "nas")
    return {
        "system": [
            {
                **web,
                "host": {
                    "hostname": "web1.home.arpa",
                    "architecture": "x86_64",
                    "os": {
                        "name": "Ubuntu",
                        "version": "24.04.1 LTS (Noble Numbat)",
                        "platform": "ubuntu",
                        "full": "Ubuntu 24.04.1 LTS (Noble Numbat)",
                        "kernel": {"name": "Linux", "release": "6.8.0-45-generic"},
                    },
                },
            },
            {
                **nas,
                "host": {
                    "hostname": "nas",
                    "architecture": "aarch64",
                    "os": {"name": "Debian GNU/Linux", "version": "12", "platform": "debian"},
                },
            },
        ],
        "interfaces": [
            {
                **web,
                "host": {"mac": "00:11:22:0a:0b:0c"},
                "interface": {"name": "eth0", "state": "up", "type": "ethernet", "mtu": 1500},
            },
            {
                **web,
                "host": {"mac": "02:42:ac:11:00:01"},
                "interface": {"name": "docker0", "state": "up", "type": "ethernet"},
            },
            {
                **web,
                "host": {"mac": "00:00:00:00:00:00"},
                "interface": {"name": "lo", "state": "unknown", "type": "loopback"},
            },
        ],
        "networks": [
            {
                **web,
                "interface": {"name": "eth0"},
                "network": {"ip": "192.168.1.20", "type": "ipv4", "netmask": "255.255.255.0"},
            },
            {
                **web,
                "interface": {"name": "eth0"},
                "network": {"ip": "fe80::211:22ff:fe0a:b0c", "type": "ipv6"},
            },
            {
                **web,
                "interface": {"name": "docker0"},
                "network": {"ip": "172.17.0.1", "type": "ipv4"},
            },
            {**web, "interface": {"name": "lo"}, "network": {"ip": "127.0.0.1", "type": "ipv4"}},
        ],
        "ports": [
            {
                **web,
                "source": {"ip": "192.168.1.20", "port": 22},
                "network": {"transport": "tcp"},
                "process": {"name": "sshd", "pid": 801},
                "interface": {"state": "listening"},
            },
            {
                **web,
                "source": {"ip": "::", "port": 443},
                "network": {"transport": "tcp"},
                "process": {"name": "nginx", "pid": 912},
                "interface": {"state": "listening"},
            },
            {
                **web,
                "source": {"ip": "192.168.1.20", "port": 51234},
                "destination": {"ip": "93.184.216.34", "port": 443},
                "network": {"transport": "tcp"},
                "process": {"name": "curl", "pid": 4021},
                "interface": {"state": "established"},
            },
            {
                **nas,
                "source": {"ip": "::", "port": 445},
                "network": {"transport": "tcp6"},
                "process": {"name": "smbd", "pid": 640},
                "interface": {"state": "listening"},
            },
        ],
        "packages": [
            {
                **web,
                "package": {
                    "name": "openssl",
                    "version": "3.0.13-0ubuntu3.4",
                    "architecture": "amd64",
                    "type": "deb",
                },
            },
            {
                **web,
                "package": {
                    "name": "nginx",
                    "version": "1.24.0-2ubuntu7",
                    "architecture": "amd64",
                    "type": "deb",
                },
            },
            {
                **nas,
                "package": {
                    "name": "samba",
                    "version": "2:4.17.12+dfsg-0+deb12u1",
                    "architecture": "arm64",
                    "type": "deb",
                },
            },
        ],
        "vulnerabilities": [
            {
                **web,
                "package": {"name": "nginx", "version": "1.24.0-2ubuntu7", "type": "deb"},
                "vulnerability": {
                    "id": "CVE-2024-7347",
                    "severity": "Medium",
                    "score": {"base": 4.7, "version": "3.1"},
                    "description": "Buffer over-read in the mp4 module of nginx.",
                    "category": "Packages",
                    "scanner": {"vendor": "Wazuh"},
                },
            },
            {
                **web,
                "package": {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "type": "deb"},
                "vulnerability": {
                    "id": "CVE-2024-13176",
                    "severity": "High",
                    "score": {"base": 7.5, "version": "3.1"},
                    "description": "A timing side-channel in ECDSA signature computation.",
                    "category": "Packages",
                    "scanner": {"vendor": "Wazuh"},
                },
            },
            {
                **nas,
                "package": {"name": "samba", "version": "2:4.17.12+dfsg-0+deb12u1", "type": "deb"},
                "vulnerability": {
                    "id": "CVE-2025-0001",
                    "severity": "Critical",
                    "score": {"base": 9.8, "version": "3.1"},
                    "description": "An example flaw, made up for the stand-in.",
                    "category": "Packages",
                    "scanner": {"vendor": "Wazuh"},
                },
            },
        ],
    }


Kind = Literal[
    "opnsense",
    "zenarmor",
    "ntopng",
    "crowdsec",
    "wazuh",
    "anthropic",
    "openai",
    "ollama",
    "discord",
]


@dataclass(frozen=True)
class Running:
    """A stand-in that is answering."""

    id: str
    kind: Kind
    url: str
    # The SHA-256 fingerprint of its certificate, if it has one, to pin it with.
    fingerprint: str | None


class StandIns:
    """The stand-ins started for a test, so the next test can stop them. OPNsense and Zenarmor
    only speak https, with a certificate they made for themselves, as they do at home."""

    def __init__(self) -> None:
        self._running: dict[str, StubServer] = {}
        self._lock = threading.Lock()

    def start(
        self,
        kind: Kind,
        *,
        token: str = "",
        api_key: str = "",
        api_secret: str = "",
        services: Collection[str] = (),
        stopped: Collection[str] = (),
        username: str = "",
        password: str = "",
        models: Collection[str] = (),
        paid: Collection[str] = (),
        webhook: str = "",
        firewall: bool = False,
    ) -> Running:
        now = datetime.now(UTC)
        handlers: dict[Kind, Handler] = {
            "ntopng": ntopng(
                token,
                sample_ntopng_hosts(now),
                sample_ntopng_interface(),
                sample_ntopng_flow_alerts(now),
                sample_ntopng_host_alerts(now),
                listed=_NTOPNG_FIREWALL if firewall else (),
                busy_ids=("1", "2") if firewall else ("0",),
                capture=sample_ntopng_capture(),
                extras=sample_ntopng_extras(now),
            ),
            "crowdsec": crowdsec(api_key, sample_crowdsec_decisions()),
            "opnsense": opnsense(
                api_key,
                api_secret,
                services,
                stopped=stopped,
                firewall_log=sample_firewall_log(),
                suricata_alerts=sample_suricata_alerts(),
                arp_table=sample_arp_table(),
                dnsmasq_leases=sample_dnsmasq_leases(),
                kea_leases=sample_kea_leases(),
                crowdsec_decisions=sample_crowdsec_plugin_decisions(),
                crowdsec_alerts=sample_crowdsec_plugin_alerts(),
            ),
            "zenarmor": zenarmor(api_key),
            "wazuh": wazuh(
                username,
                password,
                sample_wazuh_alerts(now),
                sample_wazuh_agents(now),
                sample_wazuh_states(),
            ),
            "anthropic": anthropic(api_key, models),
            "openai": openai(api_key, models),
            "ollama": ollama(api_key, models, paid),
            "discord": discord(webhook),
        }
        names: dict[Kind, str] = {
            "opnsense": "fw.home.arpa",
            "zenarmor": "fw.home.arpa",
            "wazuh": "wazuh.home.arpa",
        }
        certificate = make_certificate(names[kind]) if kind in names else None
        server = StubServer(handlers[kind], certificate)
        identifier = uuid4().hex
        with self._lock:
            self._running[identifier] = server
        return Running(
            id=identifier,
            kind=kind,
            url=server.url,
            fingerprint=certificate.fingerprint if certificate else None,
        )

    def requests(self, identifier: str) -> list[Seen]:
        """What a stand-in was asked, oldest first. Empty for one that isn't running."""
        with self._lock:
            server = self._running.get(identifier)
        return list(server.seen) if server else []

    def stop_all(self) -> None:
        with self._lock:
            servers = list(self._running.values())
            self._running.clear()
        for server in servers:
            server.stop()
