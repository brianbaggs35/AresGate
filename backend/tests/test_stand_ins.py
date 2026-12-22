import asyncio
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, cast

import pytest

from app.collectors.opnsense.firewall_log import parse
from app.collectors.opnsense.suricata_alerts import parse as parse_alerts
from app.events.event import Severity
from app.integrations import netguard, registry
from e2e import stand_ins
from e2e.stand_ins import Answer, Handler, Seen, StandIns, StubServer


def seen(path: str, **headers: str) -> Seen:
    return Seen("GET", path, headers, b"")


def basic(user: str, password: str) -> str:
    return stand_ins._basic(user, password)  # pyright: ignore[reportPrivateUsage]


def body(answer: Answer) -> Any:
    """What an answer says, as JSON."""
    return json.loads(answer.body)


class TestNtopng:
    handler = staticmethod(stand_ins.ntopng("right-token"))

    def test_it_lists_its_interfaces_for_the_token(self) -> None:
        answer = self.handler(
            seen("/lua/rest/v2/get/ntopng/interfaces.lua", authorization="Token right-token")
        )

        assert answer.status == 200
        assert {key: value for key, value in body(answer).items() if key != "rsp"} == {
            "rc": 0,
            "rc_str": "OK",
            "rc_str_hr": "Success",
        }
        assert [(item["ifid"], item["ifname"], item["name"]) for item in body(answer)["rsp"]] == [
            (0, "eth0", "eth0"),
            (1, "eth1", "LAN"),
        ]

    @pytest.mark.parametrize("authorization", ["Token wrong", "Bearer right-token", None])
    def test_it_sends_a_login_it_refuses_to_its_login_page(self, authorization: str | None) -> None:
        headers = {} if authorization is None else {"authorization": authorization}

        answer = self.handler(seen("/lua/rest/v2/get/ntopng/interfaces.lua", **headers))

        assert (answer.status, answer.headers) == (302, {"Location": "/lua/login.lua"})

    def test_it_sends_anything_else_to_the_login_page_too(self) -> None:
        answer = self.handler(seen("/other", authorization="Token right-token"))

        assert answer.status == 302


class TestNtopngNumberedLikeAFirewalls:
    """An OPNsense firewall's ntopng numbers its interfaces from 1, with gaps, and lists the
    loopback."""

    login: ClassVar[dict[str, str]] = {"authorization": "Token right-token"}
    handler = staticmethod(
        stand_ins.ntopng(
            "right-token",
            interface=stand_ins.sample_ntopng_interface(),
            listed=stand_ins._NTOPNG_FIREWALL,  # pyright: ignore[reportPrivateUsage]
            busy_ids=("1", "2"),
        )
    )

    def test_it_lists_its_interfaces_by_the_ids_it_gave_them(self) -> None:
        answer = self.handler(seen("/lua/rest/v2/get/ntopng/interfaces.lua", **self.login))

        assert [(item["ifid"], item["ifname"], item["name"]) for item in body(answer)["rsp"]] == [
            (1, "igc0", "WAN"),
            (2, "igc1", "LAN"),
            (3, "lo0", "lo0"),
            (6, "ovpns1", "ovpns1"),
        ]

    def test_it_has_no_interface_0_and_refuses_it_with_a_400(self) -> None:
        answer = self.handler(seen("/lua/rest/v2/get/interface/data.lua?ifid=0", **self.login))

        assert answer.status == 400
        assert body(answer)["rc_str"] == "INVALID_INTERFACE"

    def test_the_busy_interfaces_have_data_and_the_others_have_seen_nothing(self) -> None:
        busy = self.handler(seen("/lua/rest/v2/get/interface/data.lua?ifid=2", **self.login))
        quiet = self.handler(seen("/lua/rest/v2/get/interface/data.lua?ifid=6", **self.login))

        assert body(busy)["rsp"]["ifname"] == "eth0"
        assert body(quiet)["rsp"]["bytes"] == 0


class TestNtopngReadings:
    now = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)
    login: ClassVar[dict[str, str]] = {"authorization": "Token right-token"}

    def handler(self, **kinds: Any) -> Handler:
        return stand_ins.ntopng("right-token", **kinds)

    def test_the_hosts_of_the_local_network_are_the_ones_asked_for(self) -> None:
        handler = self.handler(hosts=stand_ins.sample_ntopng_hosts(self.now))

        local = handler(seen("/lua/rest/v2/get/host/active.lua?ifid=0&mode=local", **self.login))
        every = handler(seen("/lua/rest/v2/get/host/active.lua?ifid=0", **self.login))

        assert [item["ip"] for item in body(local)["rsp"]["data"]] == [
            "192.168.1.20",
            "192.168.1.41",
            "192.168.2.15",
        ]
        assert len(body(every)["rsp"]["data"]) == 4
        assert (body(local)["rc"], body(local)["rc_str"]) == (0, "OK")

    def test_the_interface_data_is_given_for_the_interface_it_has(self) -> None:
        handler = self.handler(interface=stand_ins.sample_ntopng_interface())

        answer = handler(seen("/lua/rest/v2/get/interface/data.lua?ifid=0", **self.login))

        assert body(answer)["rsp"]["ifname"] == "eth0"

    def test_the_other_interface_has_seen_nothing(self) -> None:
        handler = self.handler(
            hosts=stand_ins.sample_ntopng_hosts(self.now),
            interface=stand_ins.sample_ntopng_interface(),
            flow_alerts=stand_ins.sample_ntopng_flow_alerts(self.now),
            host_alerts=stand_ins.sample_ntopng_host_alerts(self.now),
        )
        quiet = "/lua/rest/v2/get/interface/data.lua?ifid=1"

        data = body(handler(seen(quiet, **self.login)))["rsp"]
        hosts = handler(seen("/lua/rest/v2/get/host/active.lua?ifid=1&mode=local", **self.login))
        flows = handler(
            seen(
                "/lua/rest/v2/get/flow/alert/list.lua?ifid=1&epoch_begin=0&epoch_end=9999999999",
                **self.login,
            )
        )
        hosts_alerts = handler(
            seen(
                "/lua/rest/v2/get/host/alert/list.lua?ifid=1&epoch_begin=0&epoch_end=9999999999",
                **self.login,
            )
        )

        assert (data["ifname"], data["bytes"], data["num_hosts"], data["num_flows"]) == (
            "eth1",
            0,
            0,
            0,
        )
        assert body(hosts)["rsp"]["data"] == []
        assert body(flows)["rsp"]["records"] == []
        assert body(hosts_alerts)["rsp"]["records"] == []

    @pytest.mark.parametrize(
        "path",
        [
            "/lua/rest/v2/get/host/active.lua",
            "/lua/rest/v2/get/interface/data.lua",
            "/lua/rest/v2/get/flow/alert/list.lua",
            "/lua/rest/v2/get/host/alert/list.lua",
        ],
    )
    def test_an_interface_it_does_not_have_is_refused_with_a_400(self, path: str) -> None:
        answer = self.handler()(seen(f"{path}?ifid=4", **self.login))
        missing = self.handler()(seen(path, **self.login))

        assert answer.status == 400
        assert body(answer) == {
            "rc": -2,
            "rc_str": "INVALID_INTERFACE",
            "rc_str_hr": "INVALID_INTERFACE",
            "rsp": {},
        }
        assert body(missing)["rc"] == -2

    def test_the_alerts_between_the_times_asked_for_come_newest_first_up_to_the_length(
        self,
    ) -> None:
        handler = self.handler(flow_alerts=stand_ins.sample_ntopng_flow_alerts(self.now))
        begin = int((self.now - timedelta(minutes=30)).timestamp())
        end = int(self.now.timestamp())

        answer = handler(
            seen(
                f"/lua/rest/v2/get/flow/alert/list.lua?ifid=0&epoch_begin={begin}&epoch_end={end}"
                "&length=1&sort=tstamp&order=desc",
                **self.login,
            )
        )
        all_of_them = handler(
            seen(
                f"/lua/rest/v2/get/flow/alert/list.lua?ifid=0&epoch_begin=0&epoch_end={end}",
                **self.login,
            )
        )

        assert [item["row_id"] for item in body(answer)["rsp"]["records"]] == ["101"]
        assert (body(answer)["recordsTotal"], body(answer)["recordsFiltered"]) == (2, 2)
        assert [item["row_id"] for item in body(all_of_them)["rsp"]["records"]] == [
            "101",
            "100",
            "99",
        ]

    def test_the_host_alerts_are_listed_apart_from_the_flow_alerts(self) -> None:
        handler = self.handler(
            flow_alerts=stand_ins.sample_ntopng_flow_alerts(self.now),
            host_alerts=stand_ins.sample_ntopng_host_alerts(self.now),
        )
        end = int(self.now.timestamp())

        answer = handler(
            seen(
                f"/lua/rest/v2/get/host/alert/list.lua?ifid=0&epoch_begin=0&epoch_end={end}",
                **self.login,
            )
        )

        assert [item["family"] for item in body(answer)["rsp"]["records"]] == ["host", "host"]

    def test_every_one_of_them_sends_a_login_it_refuses_to_the_login_page(self) -> None:
        answer = self.handler()(seen("/lua/rest/v2/get/host/active.lua?ifid=0"))

        assert answer.status == 302

    def test_the_samples_have_what_the_collectors_read(self) -> None:
        hosts = stand_ins.sample_ntopng_hosts(self.now)
        flows = stand_ins.sample_ntopng_flow_alerts(self.now)
        hosts_alerts = stand_ins.sample_ntopng_host_alerts(self.now)

        assert len({item["ip"] for item in hosts}) == len(hosts)
        assert all(
            {"ip", "mac", "name", "bytes", "thpt", "num_flows"} <= set(item) for item in hosts
        )
        assert len({item["row_id"] for item in flows + hosts_alerts}) == 5
        assert all({"tstamp", "severity", "msg", "alert_id"} <= set(item) for item in flows)
        assert all(item["family"] == "flow" for item in flows)


class TestCrowdsec:
    handler = staticmethod(stand_ins.crowdsec("right-key"))

    def test_it_has_no_decisions_for_an_address(self) -> None:
        answer = self.handler(seen("/v1/decisions", **{"x-api-key": "right-key"}))

        assert (answer.status, answer.body) == (200, "null")

    def test_it_refuses_another_key(self) -> None:
        answer = self.handler(seen("/v1/decisions", **{"x-api-key": "wrong"}))

        assert (answer.status, body(answer)) == (403, {"message": "access forbidden"})
        assert self.handler(seen("/v1/decisions")).status == 403

    def test_it_has_nothing_elsewhere(self) -> None:
        assert self.handler(seen("/other", **{"x-api-key": "right-key"})).status == 404

    def test_it_gives_the_decisions_of_the_origins_asked_for(self) -> None:
        handler = stand_ins.crowdsec("right-key", stand_ins.sample_crowdsec_decisions())
        asked = seen(
            "/v1/decisions?origins=crowdsec,cscli,cscli-import,console",
            **{"x-api-key": "right-key"},
        )

        answer = handler(asked)

        assert (answer.status, [item["id"] for item in body(answer)]) == (
            200,
            [101, 102, 103, 105],
        )
        assert answer.headers == {"Content-Type": "application/json"}

    def test_it_gives_only_the_origin_asked_for(self) -> None:
        handler = stand_ins.crowdsec("right-key", stand_ins.sample_crowdsec_decisions())

        answer = handler(seen("/v1/decisions?origins=CAPI", **{"x-api-key": "right-key"}))

        assert [item["id"] for item in body(answer)] == [104]

    def test_it_has_nothing_for_an_origin_without_decisions(self) -> None:
        handler = stand_ins.crowdsec("right-key", stand_ins.sample_crowdsec_decisions())

        answer = handler(seen("/v1/decisions?origins=lists:tor", **{"x-api-key": "right-key"}))

        assert (answer.status, answer.body) == (200, "null")

    def test_a_question_about_an_address_has_no_decisions_even_when_it_has_some(self) -> None:
        handler = stand_ins.crowdsec("right-key", stand_ins.sample_crowdsec_decisions())

        answer = handler(seen("/v1/decisions?ip=192.0.2.1", **{"x-api-key": "right-key"}))

        assert (answer.status, answer.body) == (200, "null")

    def test_the_samples_are_numbered_and_each_has_what_the_collector_reads(self) -> None:
        samples = stand_ins.sample_crowdsec_decisions()

        assert len({item["id"] for item in samples}) == len(samples)
        assert all(
            {"origin", "type", "scope", "value", "duration"} <= set(item) for item in samples
        )


def post(path: str, content: object, **headers: str) -> Seen:
    return Seen("POST", path, headers, json.dumps(content).encode())


class TestWazuh:
    now = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)
    login: ClassVar[dict[str, str]] = {"authorization": basic("a-user", "a-password")}

    def handler(self) -> Handler:
        return stand_ins.wazuh(
            "a-user",
            "a-password",
            stand_ins.sample_wazuh_alerts(self.now),
            stand_ins.sample_wazuh_agents(self.now),
            stand_ins.sample_wazuh_states(),
        )

    def token(self) -> str:
        answer = self.handler()(
            Seen("POST", "/security/user/authenticate?raw=true", self.login, b"")
        )
        assert (answer.status, answer.headers) == (200, {"Content-Type": "text/plain"})
        return str(answer.body)

    def bearer(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.token()}"}

    def test_the_manager_gives_a_token_for_the_login_and_refuses_another(self) -> None:
        refused = self.handler()(
            Seen(
                "POST", "/security/user/authenticate", {"authorization": basic("a-user", "x")}, b""
            )
        )

        assert self.token().count(".") == 2
        assert (refused.status, body(refused)["title"]) == (401, "Unauthorized")

    def test_the_manager_says_which_version_it_is_to_a_token(self) -> None:
        answer = self.handler()(seen("/", **self.bearer()))

        assert body(answer)["data"]["api_version"] == "4.9.2"

    def test_the_indexer_says_which_version_it_is_to_the_login(self) -> None:
        answer = self.handler()(seen("/", **self.login))

        assert body(answer)["version"]["number"] == "7.10.2"

    @pytest.mark.parametrize(
        "headers", [{}, {"authorization": "Bearer wrong"}, {"authorization": "Basic wrong"}]
    )
    def test_it_refuses_a_request_that_signs_in_some_other_way(
        self, headers: dict[str, str]
    ) -> None:
        for path in ("/", "/agents", "/wazuh-alerts-*/_search"):
            assert self.handler()(seen(path, **headers)).status == 401

    def test_it_lists_the_agents_to_a_token_with_the_limit_and_fields_asked_for(self) -> None:
        answer = self.handler()(seen("/agents?limit=2&select=id,status", **self.bearer()))

        data = body(answer)["data"]
        assert data["affected_items"] == [
            {"id": "000", "status": "active"},
            {"id": "001", "status": "active"},
        ]
        assert (data["total_affected_items"], data["total_failed_items"]) == (5, 0)

    def test_it_lists_every_field_of_every_agent_when_not_told_otherwise(self) -> None:
        answer = self.handler()(seen("/agents", **self.bearer()))

        items = body(answer)["data"]["affected_items"]
        assert [item["id"] for item in items] == ["000", "001", "002", "003", "004"]
        assert items[1]["name"] == "web1"

    def test_it_searches_the_alerts_newest_first_and_only_as_far_back_as_asked(self) -> None:
        asked = {
            "size": 10,
            "query": {"range": {"timestamp": {"gte": "2026-10-26T11:30:00.000Z"}}},
        }

        answer = self.handler()(post("/wazuh-alerts-*/_search", asked, **self.login))

        hits = body(answer)["hits"]["hits"]
        assert [hit["_id"] for hit in hits] == [
            "wz-alert-1",
            "wz-alert-2",
            "wz-alert-3",
            "wz-alert-4",
        ]

    def test_it_gives_no_more_alerts_than_the_size_asked_for(self) -> None:
        asked = {"size": 2, "query": {"range": {"timestamp": {"gte": "2026-10-26T00:00:00Z"}}}}

        answer = self.handler()(post("/wazuh-alerts-*/_search", asked, **self.login))

        assert [hit["_id"] for hit in body(answer)["hits"]["hits"]] == ["wz-alert-1", "wz-alert-2"]

    def test_a_search_with_no_query_finds_every_alert(self) -> None:
        answer = self.handler()(Seen("POST", "/wazuh-alerts-%2A/_search", self.login, b""))

        assert len(body(answer)["hits"]["hits"]) == 5

    def test_each_version_refuses_the_search_for_what_the_other_keeps(self) -> None:
        five = stand_ins.wazuh(
            "a-user", "a-password", findings=stand_ins.sample_wazuh_findings(self.now)
        )

        found = five(post("/wazuh-findings-v5-*/_search", {}, **self.login))
        refused = [
            five(post("/wazuh-alerts-*/_search", {}, **self.login)),
            self.handler()(post("/wazuh-findings-v5-*/_search", {}, **self.login)),
        ]

        assert len(body(found)["hits"]["hits"]) == 3
        assert [answer.status for answer in refused] == [403, 403]

    @pytest.mark.parametrize(
        ("path", "count"),
        [
            ("/wazuh-states-vulnerabilities-*/_search", 3),
            ("/wazuh-states-inventory-system*/_search", 2),
            ("/wazuh-states-inventory-interfaces*/_search", 3),
            ("/wazuh-states-inventory-networks*/_search", 4),
            ("/wazuh-states-inventory-packages*/_search", 3),
            ("/wazuh-states-inventory-ports*/_search", 4),
            ("/wazuh-states-inventory-ports%2A/_search", 4),
        ],
    )
    def test_it_searches_the_states_indices_the_way_the_collectors_ask(
        self, path: str, count: int
    ) -> None:
        answer = self.handler()(post(path, {"size": 100, "query": {"match_all": {}}}, **self.login))

        hits = body(answer)["hits"]
        assert (hits["total"], len(hits["hits"])) == ({"value": count, "relation": "eq"}, count)
        assert all("_source" in hit for hit in hits["hits"])

    def test_it_gives_no_more_of_a_states_index_than_the_size_asked_for_and_ten_by_default(
        self,
    ) -> None:
        sized = self.handler()(
            post("/wazuh-states-inventory-ports*/_search", {"size": 1}, **self.login)
        )
        unsized = self.handler()(
            Seen("POST", "/wazuh-states-inventory-ports*/_search", self.login, b"")
        )

        assert len(body(sized)["hits"]["hits"]) == 1
        assert body(sized)["hits"]["total"]["value"] == 4
        assert len(body(unsized)["hits"]["hits"]) == 4

    def test_the_ports_asked_for_by_state_are_those_that_listen(self) -> None:
        asked = {
            "size": 100,
            "query": {"bool": {"filter": [{"terms": {"interface.state": ["listening"]}}]}},
        }

        answer = self.handler()(post("/wazuh-states-inventory-ports*/_search", asked, **self.login))

        states = [hit["_source"]["interface"]["state"] for hit in body(answer)["hits"]["hits"]]
        assert states == ["listening"] * 3

    def test_a_states_index_it_was_given_nothing_for_is_empty(self) -> None:
        handler = stand_ins.wazuh("a-user", "a-password")

        answer = handler(post("/wazuh-states-vulnerabilities-*/_search", {}, **self.login))

        assert body(answer)["hits"]["hits"] == []

    @pytest.mark.parametrize(
        "path",
        [
            "/wazuh-states-inventory-users*/_search",
            "/wazuh-states-inventory-ports*/_count",
            "/wazuh-states-*/_search",
        ],
    )
    def test_it_has_no_other_states_index(self, path: str) -> None:
        assert self.handler()(post(path, {}, **self.login)).status == 404

    def test_the_sample_states_name_the_same_agents_the_manager_lists(self) -> None:
        agents = {agent["id"] for agent in stand_ins.sample_wazuh_agents(self.now)}
        states = stand_ins.sample_wazuh_states()

        named = {
            cast("dict[str, str]", document["agent"])["id"]
            for documents in states.values()
            for document in documents
        }
        assert named <= agents

    def test_it_has_nothing_elsewhere_and_a_search_is_a_post(self) -> None:
        assert self.handler()(seen("/other", **self.login)).status == 404
        assert self.handler()(seen("/other", **self.bearer())).status == 404
        assert self.handler()(seen("/wazuh-alerts-*/_search", **self.login)).status == 404

    def test_the_sample_alerts_are_dated_back_from_the_time_given(self) -> None:
        stamps = [hit["_source"]["timestamp"] for hit in stand_ins.sample_wazuh_alerts(self.now)]  # type: ignore[index]

        assert stamps[0] == "2026-10-26T11:58:00.123+0000"
        assert stamps[-1] == "2026-10-26T10:00:00.123+0000"


class TestOpnsense:
    credentials: ClassVar[dict[str, str]] = {"authorization": basic("a-key", "a-secret")}

    def handler(self, *services: str) -> Handler:
        return stand_ins.opnsense("a-key", "a-secret", services)

    def test_it_says_which_version_it_is(self) -> None:
        answer = self.handler()(
            seen("/api/diagnostics/system/system_information", **self.credentials)
        )

        assert answer.status == 200
        assert body(answer) == {
            "name": "fw.home.arpa",
            "versions": ["OPNsense 25.7.1-amd64"],
        }

    def test_it_refuses_another_key_or_secret(self) -> None:
        path = "/api/diagnostics/system/system_information"
        for authorization in (basic("a-key", "wrong"), basic("wrong", "a-secret"), None):
            headers = {} if authorization is None else {"authorization": authorization}
            answer = self.handler()(seen(path, **headers))
            assert (answer.status, body(answer)) == (
                401,
                {"status": 401, "message": "Authentication Failed"},
            )

    def test_the_services_it_has_are_running_and_the_others_are_not_installed(self) -> None:
        handler = self.handler("suricata", "openvpn")
        paths = {module.key: module.path for module in registry.OPNSENSE_MODULES}

        assert handler(seen(paths["suricata"], **self.credentials)).status == 200
        assert body(handler(seen(paths["openvpn"], **self.credentials))) == {"status": "running"}
        assert handler(seen(paths["crowdsec"], **self.credentials)).status == 404
        assert handler(seen("/api/unknown", **self.credentials)).status == 404


class TestOpnsenseTimeAndLog:
    credentials: ClassVar[dict[str, str]] = {"authorization": basic("a-key", "a-secret")}

    def handler(self, **options: Any) -> Handler:
        return stand_ins.opnsense("a-key", "a-secret", (), **options)

    def test_its_clock_shows_the_time_the_way_opnsense_does(self) -> None:
        answer = self.handler()(seen("/api/diagnostics/system/system_time", **self.credentials))

        shown = body(answer)["datetime"]
        words = shown.split()
        assert len(words) == 6
        assert words[4] == "XYZ"
        assert datetime.strptime(" ".join([*words[1:4], words[5]]), "%b %d %H:%M:%S %Y")

    def test_its_clock_can_be_in_another_time_zone(self) -> None:
        zone = timedelta(hours=-3)
        answer = self.handler(zone=zone)(
            seen("/api/diagnostics/system/system_time", **self.credentials)
        )

        words = body(answer)["datetime"].split()
        shown = datetime.strptime(" ".join([*words[1:4], words[5]]), "%b %d %H:%M:%S %Y")
        difference = shown - (datetime.now(UTC) + zone).replace(tzinfo=None)
        assert abs(difference) < timedelta(seconds=5)

    def test_its_log_is_empty_unless_it_is_given_lines(self) -> None:
        answer = self.handler()(seen("/api/diagnostics/firewall/log", **self.credentials))

        assert (answer.status, body(answer)) == (200, [])

    def test_its_log_has_the_lines_it_is_given_up_to_the_limit_asked_for(self) -> None:
        lines = [{"action": "block"}, {"action": "pass"}, {"action": "block"}]
        handler = self.handler(firewall_log=lines)

        everything = handler(seen("/api/diagnostics/firewall/log", **self.credentials))
        two = handler(seen("/api/diagnostics/firewall/log?limit=2", **self.credentials))

        assert body(everything) == lines
        assert body(two) == lines[:2]

    def test_the_time_and_the_log_need_the_key_too(self) -> None:
        for path in ("/api/diagnostics/system/system_time", "/api/diagnostics/firewall/log"):
            assert self.handler()(seen(path)).status == 401


class TestOpnsenseSuricataAlerts:
    credentials: ClassVar[dict[str, str]] = {"authorization": basic("a-key", "a-secret")}
    alerts: ClassVar[list[dict[str, object]]] = [{"alert": "one"}, {"alert": "two"}]

    def handler(self, services: tuple[str, ...] = ("suricata",)) -> Handler:
        return stand_ins.opnsense("a-key", "a-secret", services, suricata_alerts=self.alerts)

    @staticmethod
    def search(rows: object | None = None, method: str = "POST") -> Seen:
        body = b"" if rows is None else json.dumps({"rowCount": rows}).encode()
        return Seen(
            method, "/api/ids/service/query_alerts", TestOpnsenseSuricataAlerts.credentials, body
        )

    def test_a_search_answers_with_the_alerts_up_to_the_rows_asked_for(self) -> None:
        everything = self.handler()(self.search(10))
        one = self.handler()(self.search(1))

        assert (everything.status, body(everything)["rows"]) == (200, self.alerts)
        assert body(everything)["rowCount"] == 2
        assert body(one)["rows"] == self.alerts[:1]

    @pytest.mark.parametrize("asked", [None, 0, -1, "ten", 1.5])
    def test_a_search_that_doesnt_say_how_many_rows_gets_all_of_them(self, asked: object) -> None:
        answer = self.handler()(self.search(asked))

        assert body(answer)["rows"] == self.alerts

    def test_a_search_with_a_body_that_isnt_json_gets_all_of_them_too(self) -> None:
        asked = Seen("POST", "/api/ids/service/query_alerts", self.credentials, b"rowCount=1")

        assert body(self.handler()(asked))["rows"] == self.alerts

    def test_asked_any_other_way_it_answers_with_an_empty_list_as_opnsense_does(self) -> None:
        answer = self.handler()(self.search(10, method="GET"))

        assert (answer.status, body(answer)) == (200, [])

    def test_without_suricata_it_is_not_there(self) -> None:
        answer = self.handler(())(self.search(10))

        assert answer.status == 404

    def test_it_needs_the_key_too(self) -> None:
        asked = Seen("POST", "/api/ids/service/query_alerts", {}, b"")

        assert self.handler()(asked).status == 401


class TestOpnsenseCrowdsecPlugin:
    credentials: ClassVar[dict[str, str]] = {"authorization": basic("a-key", "a-secret")}
    decisions: ClassVar[list[dict[str, object]]] = [{"id": "1"}, {"id": "2"}]
    alerts: ClassVar[list[dict[str, object]]] = [{"id": "9"}]

    def handler(self, services: tuple[str, ...] = ("crowdsec",)) -> Handler:
        return stand_ins.opnsense(
            "a-key",
            "a-secret",
            services,
            crowdsec_decisions=self.decisions,
            crowdsec_alerts=self.alerts,
        )

    @staticmethod
    def search(table: str, rows: object | None = None, method: str = "POST") -> Seen:
        body = b"" if rows is None else json.dumps({"rowCount": rows}).encode()
        return Seen(
            method, f"/api/crowdsec/{table}/search", TestOpnsenseCrowdsecPlugin.credentials, body
        )

    def test_each_table_answers_with_its_rows_up_to_the_rows_asked_for(self) -> None:
        decisions = self.handler()(self.search("decisions", 10))
        one = self.handler()(self.search("decisions", 1))
        alerts = self.handler()(self.search("alerts", 10))

        assert (decisions.status, body(decisions)["rows"]) == (200, self.decisions)
        assert (body(decisions)["total"], body(decisions)["rowCount"]) == (2, 2)
        assert (body(one)["rows"], body(one)["total"]) == (self.decisions[:1], 2)
        assert body(alerts)["rows"] == self.alerts

    def test_a_search_that_doesnt_say_how_many_rows_gets_all_of_them(self) -> None:
        assert body(self.handler()(self.search("decisions")))["rows"] == self.decisions

    def test_asked_any_other_way_it_answers_with_an_empty_table(self) -> None:
        answer = self.handler()(self.search("decisions", 10, method="GET"))

        assert (answer.status, body(answer)["rows"]) == (200, [])

    def test_without_the_plugin_it_is_not_there(self) -> None:
        for table in ("decisions", "alerts"):
            assert self.handler(())(self.search(table, 10)).status == 404

    def test_the_plugin_is_running_when_it_is_installed(self) -> None:
        answer = self.handler()(seen("/api/crowdsec/service/status", **self.credentials))

        assert (answer.status, body(answer)) == (200, {"status": "running"})

    def test_it_needs_the_key_too(self) -> None:
        asked = Seen("POST", "/api/crowdsec/alerts/search", {}, b"")

        assert self.handler()(asked).status == 401

    def test_its_samples_are_the_plugins_rows(self) -> None:
        decisions = stand_ins.sample_crowdsec_plugin_decisions()
        alerts = stand_ins.sample_crowdsec_plugin_alerts()

        # The same attacker as the standalone sample bans, so it is one when both are read.
        assert decisions[0]["id"] == str(stand_ins.sample_crowdsec_decisions()[0]["id"])
        assert [row["source"] for row in decisions] == ["crowdsec", "cscli", "CAPI", "crowdsec"]
        assert str(decisions[3]["expiration"]).startswith("-")
        assert len(alerts) == 2
        assert alerts[0]["id"] == decisions[0]["alert_id"]


class TestOpnsenseDevices:
    credentials: ClassVar[dict[str, str]] = {"authorization": basic("a-key", "a-secret")}
    table: ClassVar[list[dict[str, object]]] = [{"mac": "aa:bb:cc:00:11:22", "ip": "192.168.1.9"}]

    def handler(self, *services: str, **options: Any) -> Handler:
        return stand_ins.opnsense("a-key", "a-secret", services, **options)

    def test_its_arp_table_is_empty_unless_it_is_given_entries(self) -> None:
        path = "/api/diagnostics/interface/get_arp"

        assert body(self.handler()(seen(path, **self.credentials))) == []
        given = self.handler(arp_table=self.table)(seen(path, **self.credentials))
        assert (given.status, body(given)) == (200, self.table)

    @pytest.mark.parametrize(
        ("service", "path", "option"),
        [
            ("dnsmasq", "/api/dnsmasq/leases/search", "dnsmasq_leases"),
            ("kea", "/api/kea/leases4/search", "kea_leases"),
        ],
    )
    def test_the_leases_of_a_dhcp_server_are_there_if_it_is_installed(
        self, service: str, path: str, option: str
    ) -> None:
        leases = [{"hwaddr": "aa:bb:cc:00:11:22", "address": "192.168.1.9"}]
        installed = self.handler(service, **{option: leases})
        missing = self.handler(**{option: leases})

        answer = installed(seen(path, **self.credentials))
        assert (answer.status, body(answer)) == (
            200,
            {"total": 1, "rowCount": 1, "current": 1, "rows": leases},
        )
        assert missing(seen(path, **self.credentials)).status == 404

    def test_one_dhcp_server_is_not_the_other(self) -> None:
        handler = self.handler("dnsmasq")

        assert handler(seen("/api/kea/leases4/search", **self.credentials)).status == 404

    @pytest.mark.parametrize(
        "path",
        [
            "/api/diagnostics/interface/get_arp",
            "/api/dnsmasq/leases/search",
            "/api/kea/leases4/search",
        ],
    )
    def test_they_need_the_key_too(self, path: str) -> None:
        assert self.handler("dnsmasq", "kea")(seen(path)).status == 401


class TestSampleSuricataAlerts:
    def test_they_are_two_recent_alerts_that_the_collector_reads(self) -> None:
        events = parse_alerts(list(stand_ins.sample_suricata_alerts()))

        assert [event.severity for event in events] == [Severity.MEDIUM, Severity.LOW]
        now = datetime.now(UTC)
        assert all(
            timedelta(0) < now - event.occurred_at < timedelta(minutes=1) for event in events
        )
        assert len({event.fingerprint for event in events}) == 2


class TestSampleFirewallLog:
    def test_it_is_three_recent_lines_that_the_collector_reads_newest_first(self) -> None:
        now = datetime.now(UTC)

        events = parse(list(stand_ins.sample_firewall_log()), timedelta(0), now)

        assert [event.severity for event in events] == [Severity.LOW, Severity.INFO, Severity.INFO]
        assert [now - event.occurred_at < timedelta(seconds=30) for event in events] == [True] * 3
        assert [event.occurred_at for event in events] == sorted(
            (event.occurred_at for event in events), reverse=True
        )
        assert len({event.fingerprint for event in events}) == 3


class TestZenarmor:
    handler = staticmethod(stand_ins.zenarmor("right-key"))

    def test_it_lists_policies_for_the_key(self) -> None:
        answer = self.handler(seen("/policies", authorization=basic("right-key", "")))

        assert (answer.status, body(answer)) == (200, {"policies": []})

    def test_it_refuses_another_key_and_other_paths(self) -> None:
        assert self.handler(seen("/policies", authorization=basic("wrong", ""))).status == 401
        assert self.handler(seen("/policies")).status == 401
        assert self.handler(seen("/other", authorization=basic("right-key", ""))).status == 401


@pytest.fixture
def running():
    stand_ins_started = StandIns()
    try:
        yield stand_ins_started
    finally:
        stand_ins_started.stop_all()


def fetch(url: str, **headers: str) -> tuple[int, str]:
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310  # nosec B310
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


class TestAiProviders:
    """The stand-ins for the providers' APIs refuse what the real ones would."""

    anthropic = staticmethod(stand_ins.anthropic("right-key", {"claude-haiku-5-5"}))
    openai = staticmethod(stand_ins.openai("right-key", {"gpt-6-luna"}))
    ollama = staticmethod(stand_ins.ollama("right-key", {"qwen3:8b"}))

    def test_anthropic_answers_only_the_messages_api_for_its_key_version_and_models(self) -> None:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        asked = {"model": "claude-haiku-5-5", "max_tokens": 5}

        assert self.anthropic(post("/v1/messages", asked, **good)).status == 200
        assert self.anthropic(seen("/v1/messages", **good)).status == 404
        assert self.anthropic(post("/v1/other", asked, **good)).status == 404
        assert (
            self.anthropic(post("/v1/messages", asked, **{**good, "x-api-key": "no"})).status == 401
        )
        assert (
            self.anthropic(post("/v1/messages", asked, **{"x-api-key": "right-key"})).status == 401
        )
        assert (
            self.anthropic(post("/v1/messages", {**asked, "model": "gone"}, **good)).status == 404
        )
        assert (
            self.anthropic(post("/v1/messages", {"model": "claude-haiku-5-5"}, **good)).status
            == 404
        )

    def test_anthropic_gives_a_reading_when_asked_for_one(self) -> None:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        schema: dict[str, object] = {
            "format": {"type": "json_schema", "schema": {"properties": {"classification": {}}}}
        }
        asked: dict[str, object] = {
            "model": "claude-haiku-5-5",
            "max_tokens": 900,
            "output_config": schema,
            "messages": [{"role": "user", "content": "HOST_7 was scanned"}],
        }

        answer = self.anthropic(post("/v1/messages", asked, **good))

        body = json.loads(answer.body)
        said = json.loads(body["content"][0]["text"])
        assert said["classification"] == "probe"
        assert "HOST_7" in said["story"]
        assert body["stop_reason"] == "end_turn"

    def test_anthropic_judges_each_family_it_is_asked_about(self) -> None:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        schema: dict[str, object] = {
            "format": {"type": "json_schema", "schema": {"properties": {"families": {}}}}
        }
        asked: dict[str, object] = {
            "model": "claude-haiku-5-5",
            "max_tokens": 900,
            "output_config": schema,
            "messages": [
                {"role": "user", "content": "Families to judge:\n\nF1: a scan\n  x\n\nF2: another"}
            ],
        }

        body = json.loads(self.anthropic(post("/v1/messages", asked, **good)).body)

        said = json.loads(body["content"][0]["text"])
        assert [(each["id"], each["classification"]) for each in said["families"]] == [
            ("F1", "probe"),
            ("F2", "probe"),
        ]
        assert body["stop_reason"] == "end_turn"

    def chat(self, content: str) -> dict[str, Any]:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        schema: dict[str, object] = {
            "format": {"type": "json_schema", "schema": {"properties": {"lookups": {}}}}
        }
        asked: dict[str, object] = {
            "model": "claude-haiku-5-5",
            "max_tokens": 1500,
            "output_config": schema,
            "messages": [{"role": "user", "content": content}],
        }
        body = json.loads(self.anthropic(post("/v1/messages", asked, **good)).body)
        return json.loads(body["content"][0]["text"])

    def test_anthropic_looks_up_what_needs_attention_and_then_answers_citing_it(self) -> None:
        first = self.chat("Overview.\n\nThe owner asks: What needs my attention?")
        second = self.chat(
            'Overview.\n\n<data label="open incidents">\n[incident 7] high\n</data>\n\n'
            "The owner asks: What needs my attention?"
        )

        assert [lookup["tool"] for lookup in first["lookups"]] == ["open_incidents"]
        assert first["answer"] == ""
        assert second["lookups"] == []
        assert second["answer"] == "Start with incident 7: it is the one that needs you most."
        assert second["cites"] == ["incident 7"]
        assert second["actions"] == [
            {"kind": "open", "target": "incident 7", "value": None, "note": None, "also": []},
            {
                "kind": "status",
                "target": "incident 7",
                "value": "investigating",
                "note": None,
                "also": [],
            },
        ]

    def test_anthropic_proposes_a_change_to_the_incidents_it_was_shown(self) -> None:
        first = self.chat("Overview.\n\nThe owner asks: Please dismiss the noise.")
        second = self.chat(
            'Overview.\n\n<data label="open incidents">\n[incident 7] high\n[incident 9] low\n'
            "</data>\n\nThe owner asks: Please dismiss the noise."
        )

        assert [lookup["tool"] for lookup in first["lookups"]] == ["open_incidents"]
        assert second["actions"] == [
            {
                "kind": "status",
                "target": "incident 7",
                "value": "dismissed",
                "note": None,
                "also": ["incident 9"],
            }
        ]

    def test_anthropic_says_nothing_needs_attention_when_nothing_was_found(self) -> None:
        said = self.chat(
            '<data label="open incidents">\nThere are no open incidents.\n</data>\n\n'
            "The owner asks: Anything needing attention?"
        )

        assert said["answer"] == "Nothing needs your attention right now."
        assert said["cites"] == []
        assert said["actions"] == []

    def test_anthropic_looks_up_the_integrations_when_asked_about_them(self) -> None:
        first = self.chat("The owner asks: Are my integrations working?")
        second = self.chat(
            '<data label="integrations">\n[integration opnsense] OPNsense\n</data>\n\n'
            "The owner asks: Are my integrations working?"
        )

        assert [lookup["tool"] for lookup in first["lookups"]] == ["integrations"]
        assert second["cites"] == ["integration opnsense"]

    def test_anthropic_looks_up_the_nas_when_asked_about_storage_and_cites_the_device(self) -> None:
        first = self.chat("The owner asks: What is on the storage?")
        second = self.chat(
            '<data label="device nas">\n[device 4] nas, made by Synology\n</data>\n\n'
            "The owner asks: What is on the storage?"
        )

        assert [(lookup["tool"], lookup["name"]) for lookup in first["lookups"]] == [
            ("device", "nas")
        ]
        assert second["answer"] == "Start with device 4: it is the one that needs you most."
        assert second["cites"] == ["device 4"]
        assert second["actions"] == []

    def test_anthropic_answers_any_other_question_straight_away(self) -> None:
        said = self.chat("The owner asks: How are you?")

        assert said == {
            "lookups": [],
            "answer": "All quiet on the home network.",
            "cites": [],
            "actions": [],
        }

    def agent(self, content: str) -> dict[str, Any]:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        schema: dict[str, object] = {
            "format": {
                "type": "json_schema",
                "schema": {"properties": {"summary": {}, "findings": {}, "lookups": {}}},
            }
        }
        asked: dict[str, object] = {
            "model": "claude-haiku-5-5",
            "max_tokens": 1500,
            "output_config": schema,
            "messages": [{"role": "user", "content": content}],
        }
        body = json.loads(self.anthropic(post("/v1/messages", asked, **good)).body)
        return json.loads(body["content"][0]["text"])

    def test_anthropic_reports_the_first_incident_an_agent_was_shown(self) -> None:
        said = self.agent('<data label="open incidents">\n[incident 7] high\n</data>')

        assert said["lookups"] == []
        assert said["summary"] == "Start with incident 7: it is the one that needs you most."
        assert [(each["severity"], each["cites"]) for each in said["findings"]] == [
            ("high", ["incident 7"])
        ]

    def test_anthropic_reports_nothing_to_an_agent_that_was_shown_no_incident(self) -> None:
        said = self.agent("There are no open incidents.")

        assert said == {"summary": "Nothing needs your attention.", "findings": [], "lookups": []}

    def test_anthropic_gives_a_reading_naming_no_device_when_the_prompt_has_none(self) -> None:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        schema: dict[str, object] = {"format": {"schema": {"properties": {"classification": {}}}}}
        no_device: list[list[dict[str, str]]] = [[{"role": "user", "content": "nothing"}], []]

        for messages in no_device:
            asked: dict[str, object] = {
                "model": "claude-haiku-5-5",
                "max_tokens": 900,
                "output_config": schema,
                "messages": messages,
            }
            said = json.loads(
                json.loads(self.anthropic(post("/v1/messages", asked, **good)).body)["content"][0][
                    "text"
                ]
            )
            assert said["story"].startswith("It tried the ports of A device")

    def test_anthropic_says_ok_to_a_schema_that_is_not_for_a_reading(self) -> None:
        good = {"x-api-key": "right-key", "anthropic-version": "2023-06-01"}
        asked: dict[str, object] = {
            "model": "claude-haiku-5-5",
            "max_tokens": 5,
            "output_config": {"format": {"schema": {"properties": {"other": {}}}}},
        }

        body = json.loads(self.anthropic(post("/v1/messages", asked, **good)).body)

        assert body["content"][0]["text"] == "OK"

    def test_openai_answers_only_the_responses_api_for_its_key_models_and_enough_tokens(
        self,
    ) -> None:
        good = {"authorization": "Bearer right-key"}
        asked = {"model": "gpt-6-luna", "max_output_tokens": 16}

        assert self.openai(post("/v1/responses", asked, **good)).status == 200
        assert self.openai(post("/v1/other", asked, **good)).status == 404
        assert self.openai(seen("/v1/responses", **good)).status == 404
        assert self.openai(post("/v1/responses", asked, authorization="Bearer no")).status == 401
        assert self.openai(post("/v1/responses", {**asked, "model": "gone"}, **good)).status == 400
        assert (
            self.openai(post("/v1/responses", {**asked, "max_output_tokens": 15}, **good)).status
            == 400
        )

    def test_openai_refuses_no_reasoning_from_the_models_that_always_think(self) -> None:
        good = {"authorization": "Bearer right-key"}
        always = stand_ins.openai("right-key", {"gpt-6-luna", "gpt-6-astra", "gpt-6.1-sol"})
        none = {"reasoning": {"effort": "none"}, "max_output_tokens": 16}

        assert always(post("/v1/responses", {"model": "gpt-6-luna", **none}, **good)).status == 200
        for model in ("gpt-6-astra", "gpt-6.1-sol"):
            assert always(post("/v1/responses", {"model": model, **none}, **good)).status == 400
            low = {"model": model, "reasoning": {"effort": "low"}, "max_output_tokens": 16}
            assert always(post("/v1/responses", low, **good)).status == 200

    def test_ollama_lists_its_models_answers_for_them_and_wants_its_key_if_it_has_one(self) -> None:
        good = {"authorization": "Bearer right-key"}

        tags = self.ollama(seen("/api/tags", **good))

        assert [model["name"] for model in body(tags)["models"]] == ["qwen3:8b"]
        assert self.ollama(seen("/api/tags")).status == 401
        assert self.ollama(post("/api/chat", {"model": "qwen3:8b"}, **good)).status == 200
        assert self.ollama(post("/api/chat", {"model": "gone"}, **good)).status == 404
        assert self.ollama(seen("/api/other", **good)).status == 404
        assert stand_ins.ollama("", {"a:1b"})(seen("/api/tags")).status == 200

    def test_an_ollama_model_that_needs_a_plan_is_listed_but_answers_402(self) -> None:
        handler = stand_ins.ollama("", {"free:1b", "big:675b"}, {"big:675b"})

        assert handler(post("/api/chat", {"model": "big:675b"})).status == 402
        assert handler(post("/api/chat", {"model": "free:1b"})).status == 200
        assert handler(seen("/api/tags")).status == 200


class TestDiscord:
    handler = staticmethod(stand_ins.discord("1/abc"))
    agent: ClassVar[dict[str, str]] = {"user-agent": "DiscordBot (https://example.test, 1.0)"}

    def test_a_message_to_the_webhook_it_knows_is_taken(self) -> None:
        message = {"embeds": [{"title": "t"}]}

        assert self.handler(post("/api/webhooks/1/abc", message, **self.agent)).status == 204
        assert self.handler(post("/api/v10/webhooks/1/abc", message, **self.agent)).status == 204
        assert (
            self.handler(post("/api/webhooks/1/abc", {"content": "hi"}, **self.agent)).status == 204
        )

    def test_a_message_that_is_waited_for_is_answered_with_its_name(self) -> None:
        handler = stand_ins.discord("1/abc")
        message = {"embeds": [{"title": "t"}]}

        first = handler(post("/api/webhooks/1/abc?wait=true", message, **self.agent))
        second = handler(post("/api/v10/webhooks/1/abc?wait=true", message, **self.agent))

        assert (first.status, second.status) == (200, 200)
        assert body(first)["id"] != body(second)["id"]
        assert body(first)["embeds"] == message["embeds"]

    def test_a_message_that_was_made_can_be_edited_and_one_that_was_not_cannot(self) -> None:
        handler = stand_ins.discord("1/abc")
        made = body(handler(post("/api/webhooks/1/abc?wait=true", {"content": "a"}, **self.agent)))
        edit = Seen(
            "PATCH",
            f"/api/webhooks/1/abc/messages/{made['id']}",
            self.agent,
            json.dumps({"content": "b"}).encode(),
        )
        unknown = Seen(
            "PATCH", "/api/webhooks/1/abc/messages/1", self.agent, json.dumps({}).encode()
        )

        changed = handler(edit)
        missing = handler(unknown)

        assert (changed.status, body(changed)["content"]) == (200, "b")
        assert (missing.status, body(missing)["code"]) == (404, 10008)

    def test_another_webhook_is_unknown(self) -> None:
        answer = self.handler(post("/api/webhooks/1/other", {"content": "hi"}, **self.agent))

        assert answer.status == 404
        assert body(answer) == {"message": "Unknown Webhook", "code": 10015}

    def test_a_message_with_nothing_in_it_is_refused(self) -> None:
        messages: tuple[object, ...] = ({}, {"embeds": []}, {"content": ""}, [], "text")
        for message in messages:
            answer = self.handler(post("/api/webhooks/1/abc", message, **self.agent))
            assert (answer.status, body(answer)["code"]) == (400, 50006)

    def test_a_body_that_is_not_json_is_refused(self) -> None:
        asked = Seen("POST", "/api/webhooks/1/abc", self.agent, b"{not json")

        assert self.handler(asked).status == 400

    def test_a_request_without_discords_user_agent_is_blocked(self) -> None:
        message = {"content": "hi"}

        assert self.handler(post("/api/webhooks/1/abc", message)).status == 403
        assert (
            self.handler(post("/api/webhooks/1/abc", message, **{"user-agent": "x"})).status == 403
        )

    def test_anything_else_is_not_found(self) -> None:
        assert self.handler(seen("/api/webhooks/1/abc", **self.agent)).status == 404
        assert self.handler(post("/api/other", {"content": "hi"}, **self.agent)).status == 404
        assert (
            self.handler(
                Seen("PATCH", "/api/webhooks/1/abc", self.agent, b"{}"),
            ).status
            == 404
        )
        assert self.handler(post("/api/webhooks/1/abc/messages/1", {}, **self.agent)).status == 404


class TestStandIns:
    def test_ntopng_can_be_started_numbered_like_a_firewalls(self, running: StandIns) -> None:
        plain = running.start("ntopng", token="a-token")
        firewall = running.start("ntopng", token="a-token", firewall=True)

        def listed(url: str) -> list[int]:
            _, text = fetch(
                url + "/lua/rest/v2/get/ntopng/interfaces.lua", Authorization="Token a-token"
            )
            return [item["ifid"] for item in json.loads(text)["rsp"]]

        assert listed(plain.url) == [0, 1]
        assert listed(firewall.url) == [1, 2, 3, 6]

    def test_ntopng_and_crowdsec_answer_over_plain_http(self, running: StandIns) -> None:
        ntopng = running.start("ntopng", token="a-token")
        crowdsec = running.start("crowdsec", api_key="a-key")

        assert ntopng.url.startswith("http://127.0.0.1:")
        assert ntopng.fingerprint is None
        assert (
            fetch(
                ntopng.url + "/lua/rest/v2/get/ntopng/interfaces.lua", Authorization="Token a-token"
            )[0]
            == 200
        )
        assert fetch(crowdsec.url + "/v1/decisions", **{"X-Api-Key": "a-key"}) == (200, "null")
        status, text = fetch(crowdsec.url + "/v1/decisions?origins=cscli", **{"X-Api-Key": "a-key"})
        assert (status, [item["id"] for item in json.loads(text)]) == (200, [102])

    @pytest.mark.parametrize("kind", ["opnsense", "zenarmor"])
    def test_opnsense_and_zenarmor_have_a_certificate_of_their_own(
        self, running: StandIns, kind: stand_ins.Kind
    ) -> None:
        started = running.start(kind, api_key="a-key", api_secret="a-secret")
        origin = netguard.parse_origin(started.url, allow_http=False)

        [der, *_] = asyncio.run(netguard.look_up_chain(netguard.HOME_NETWORK_AND_LOOPBACK, origin))
        presented = netguard.describe_certificate(der)

        assert started.url.startswith("https://127.0.0.1:")
        assert started.fingerprint == presented.fingerprint
        assert presented.names == ["fw.home.arpa", "127.0.0.1"]

    def test_wazuh_has_a_certificate_of_its_own_and_answers_to_the_login_it_was_started_with(
        self, running: StandIns
    ) -> None:
        started = running.start("wazuh", username="a-user", password="a-password")
        origin = netguard.parse_origin(started.url, allow_http=False)

        [der, *_] = asyncio.run(netguard.look_up_chain(netguard.HOME_NETWORK_AND_LOOPBACK, origin))
        presented = netguard.describe_certificate(der)

        assert started.url.startswith("https://127.0.0.1:")
        assert started.fingerprint == presented.fingerprint
        assert presented.names == ["wazuh.home.arpa", "127.0.0.1"]

    def test_each_is_a_server_of_its_own(self, running: StandIns) -> None:
        first = running.start("ntopng", token="a")
        second = running.start("ntopng", token="b")

        assert first.id != second.id
        assert first.url != second.url

    def test_they_all_stop_together(self, running: StandIns) -> None:
        started = running.start("crowdsec", api_key="a-key")
        assert fetch(started.url + "/v1/decisions")[0] == 403

        running.stop_all()

        with pytest.raises(urllib.error.URLError):
            fetch(started.url + "/v1/decisions")
        running.stop_all()


def test_a_stub_server_is_the_same_class_the_tests_use() -> None:
    from tests import stubs

    assert stubs.StubServer is StubServer
