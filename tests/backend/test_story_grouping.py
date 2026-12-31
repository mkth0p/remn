"""Stories of one intrusion that no logon joins: what the intruder left or used, and a host seen in their hands twice."""

from __future__ import annotations

import uuid

import pytest
from test_stories import DANIEL, SCM, SETTINGS, T0, ev, finding

from services.analysis.stories import _attempt, _own_file, build_stories, stories_for_store
from services.store.casestore import StoreRegistry
from services.store.writers import EventWriter  # noqa: E402

IIS = {"provider": "Microsoft-Windows-IIS-Logging", "channel": "IIS W3C log", "category": "collection:iis", "artifactType": "iis"}
SYSMON = {"provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational"}
W3WP = "C:\\Windows\\System32\\inetsrv\\w3wp.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
DAY = 1440
WEB, WEB2, SQL, PRN, WS = (f"{h}.northstar.example" for h in ("WEB-01", "WEB-02", "SQL-01", "PRN-01", "WS-009"))
ATTACKER, SECOND = "203.0.113.50", "203.0.113.99"


def _web(n, minutes, host, ip, url, status):
    return ev(n, minutes, base=IIS, computer=host, ipAddress=ip, url=url, status=str(status), operation="GET", query="a=b.example")


def _ran(n, minutes, host, image, parent=W3WP, user="IIS APPPOOL\\Shop"):
    return ev(n, minutes, base=SYSMON, eventId=1, computer=host, image=image, commandLine=image, parentImage=parent, user=user, processGuid=f"{{{n}}}")


def _service(n, minutes, host, name, file):
    return ev(n, minutes, base=SCM, eventId=7045, computer=host, serviceName=name, serviceFile=file)


def _looked_up(n, minutes, host, name, **fields):
    return ev(n, minutes, base=SYSMON, eventId=22, computer=host, query=name, **fields)


def _web_intrusion():
    """Two weeks on a web server no logon explains, then a database server; and three things that are none of it."""
    events = [
        # the exploit, then its shell
        _web(1, 0, WEB, ATTACKER, "/x", 404),
        _web(2, 1, WEB, ATTACKER, "/x", 200),
        _ran(3, 1.2, WEB, CMD),
        # three days on, the web shell from the same address
        _web(4, 3.5 * DAY, WEB, ATTACKER, "/shell.aspx", 200),
        _ran(5, 3.5 * DAY + 0.2, WEB, CMD),
        # a week in, from another address, through the same worker process
        _web(6, 7 * DAY, WEB, SECOND, "/shell.aspx", 200),
        _ran(7, 7 * DAY + 0.1, WEB, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        _looked_up(8, 7 * DAY + 0.2, WEB, "cdn.evil-updates.example"),
        # then SYSTEM's service, and the same one on the database server over svc_web's admin share
        _service(9, 10 * DAY, WEB, "WinUpdSvc", "C:\\ProgramData\\upd.exe -k"),
        ev(10, 10 * DAY + 50, eventId=4624, computer=SQL, targetUser="svc_web", targetDomain="NORTHSTAR", targetLogonId="0x77", logonType=3, ipAddress="10.0.0.5"),
        ev(11, 10 * DAY + 51, eventId=5140, computer=SQL, subjectUser="svc_web", subjectDomain="NORTHSTAR", subjectLogonId="0x77", shareName="\\\\*\\ADMIN$"),
        _service(12, 10 * DAY + 52, SQL, "WinUpdSvc", '"C:\\ProgramData\\upd.exe"'),
        _looked_up(13, 13 * DAY, SQL, "cdn.evil-updates.example"),
        # none of it: the same address turned away by another server, an employee's own malware, a printer server's service
        _web(20, 2, WEB2, ATTACKER, "/x", 404),
        _ran(21, 2 * DAY, WS, "C:\\Users\\carla.morel\\Downloads\\invoice.exe", "C:\\Windows\\explorer.exe", "NORTHSTAR\\carla.morel"),
        _looked_up(22, 2 * DAY + 1, WS, "other-malware.example", user="NORTHSTAR\\carla.morel"),
        _service(23, 10 * DAY + 20, PRN, "Spooler2", "C:\\Temp\\s.exe"),
    ]  # fmt: skip
    findings = [
        finding("web-attempt", "high", [1, 20], attack=["T1190"], ipAddress=ATTACKER),
        finding("web-exploit", "critical", [2], attack=["T1190"], ipAddress=ATTACKER),
        finding("worker-shell", "critical", [3, 5, 7], attack=["T1505.003"]),
        finding("web-shell", "high", [4, 6], attack=["T1505.003"]),
        finding("known-c2", "critical", [8, 13, 22], attack=["T1071"]),
        finding("service", "critical", [9, 12, 23], attack=["T1543.003"]),
        finding("malware", "critical", [21], attack=["T1204"]),
    ]
    return events, findings


def _titles(res, ids):
    return sorted({s["title"] for s in res["stories"] if s["id"] in ids})


def test_an_intrusion_over_two_weeks_that_no_logon_joins_is_one_incident_and_nothing_else_is_in_it():
    events, findings = _web_intrusion()
    res = build_stories(events, [], findings, SETTINGS, measures={})
    [incident] = res["incidents"]
    # four stretches of the web server, the service account's story and the database server's own
    assert len(incident["stories"]) == 6 and _titles(res, incident["stories"]) == [SQL, WEB, "northstar\\svc_web"]
    alone = {s["title"] for s in res["stories"] if not s["incident"]}
    assert alone == {PRN, "northstar\\carla.morel"}
    # the server that refused the same address has no story
    assert [u["ref"] for u in res["unstoried"]] == ["event:20"]
    kinds = {link["kind"] for s in res["stories"] for link in s["links"]}
    assert kinds == {"mark", "again"}
    first = min((s for s in res["stories"] if s["title"] == WEB), key=lambda s: s["start"])
    [back] = first["links"]
    assert back["confidence"] == "medium" and back["basis"] == f"the outside address {ATTACKER} is in flagged records on {WEB}, 3.5 days apart"


def test_a_finding_marked_false_positive_joins_nothing_by_its_mark():
    events, findings = _web_intrusion()
    for f in findings:
        if f["ruleId"] == "known-c2":
            f["status"] = "false_positive"
    res = build_stories(events, [], findings, SETTINGS, measures={})
    assert not any("evil-updates" in link["basis"] for s in res["stories"] for link in s["links"])


def _two_hosts(row, other_hosts=0, severity="critical", apart=60, measures=None, **kw):
    """One rule's finding on the same mark on two hosts, and the mark with no finding on others."""
    events = [row(1, 0, "A-01"), row(2, apart, "B-01"), *(row(10 + i, i, f"C-{i:02}") for i in range(other_hosts))]
    return build_stories(events, [], [finding("r", severity, [1, 2], attack=["T1071"])], SETTINGS, measures=measures or {}, **kw)


def test_a_mark_joins_two_hosts_only_when_it_is_rare_enough_to_be_the_intruders():
    c2 = lambda n, m, host: _looked_up(n, m, host, "beacon.evil-updates.example")  # noqa: E731
    assert len(_two_hosts(c2)["incidents"]) == 1
    # on five hosts with a finding on two: something the organisation runs
    assert not _two_hosts(c2, other_hosts=3)["incidents"]
    # the rows given are not the whole case: the store's count decides
    assert not _two_hosts(c2, hosts_with=lambda mark: 40)["incidents"]
    # one of the most visited domains is no one's mark
    assert not _two_hosts(lambda n, m, h: _looked_up(n, m, h, "raw.githubusercontent.com"))["incidents"]
    # past a month it is not one intrusion
    assert not _two_hosts(c2, apart=40 * DAY)["incidents"]
    # a rule that fires on clean machines ties nothing
    noisy = {"r": {"hits": 5, "clean": {"scope": 9, "findings": 3}}}
    assert not _two_hosts(c2, measures=noisy)["incidents"]


def test_windows_own_programs_and_an_administrators_tool_are_no_marks():
    for file, name in (
        ("%SystemRoot%\\PSEXESVC.exe", "PSEXESVC"),
        ("C:\\Windows\\System32\\svchost.exe", "PSEXESVC"),
        ("C:\\Program Files\\Agent\\a.exe", "paexec"),
    ):
        assert not _two_hosts(lambda n, m, h, file=file, name=name: _service(n, m, h, name, file))["incidents"]
    assert _own_file('"C:\\Users\\bob\\Downloads\\x.exe" /q') == _own_file("C:\\Users\\eve\\Downloads\\x.exe") == "c:\\users\\*\\downloads\\x.exe"
    assert _own_file("C:\\Windows\\Temp\\x.exe") and not _own_file("C:\\Windows\\System32\\cmd.exe /c x") and not _own_file("cmd.exe")


def test_an_address_refused_is_no_mark():
    assert _attempt(_web(1, 0, WEB, ATTACKER, "/x", 404)) and not _attempt(_web(1, 0, WEB, ATTACKER, "/x", 200))
    # an exploit can run in a request answered 500
    assert not _attempt(_web(1, 0, WEB, ATTACKER, "/x", 500))
    assert _attempt(ev(1, 0, eventId=4625, computer=WEB, targetUser="x"))


def test_a_host_seen_in_an_intruders_hands_twice_in_a_week_is_one_incident_and_not_three_weeks_later():
    def twice(days, severity="critical"):
        events = [_service(1, 0, PRN, "One", "C:\\Temp\\1.exe"), _service(2, days * DAY, PRN, "Two", "C:\\Temp\\2.exe")]
        return build_stories(events, [], [finding("r", severity, [1, 2], attack=["T1543.003"])], SETTINGS, measures={})

    assert len(twice(4)["stories"]) == 2 and len(twice(4)["incidents"]) == 1
    assert len(twice(21)["stories"]) == 2 and not twice(21)["incidents"]
    # neither sign is sure alone: a rule never measured, of high severity
    assert not twice(4, "high")["incidents"]


def test_two_people_apart_stay_apart():
    """Two people's own malware on two workstations in one afternoon: same rule, nothing shared."""
    events = [
        _ran(1, 0, "WS-001", "C:\\Users\\daniel.roy\\a.exe", "C:\\Windows\\explorer.exe", "NORTHSTAR\\daniel.roy"),
        _ran(2, 30, "WS-002", "C:\\Users\\carla.morel\\b.exe", "C:\\Windows\\explorer.exe", "NORTHSTAR\\carla.morel"),
    ]
    res = build_stories(events, [], [finding("r", "critical", [1, 2], attack=["T1204"])], SETTINGS, measures={})
    assert len(res["stories"]) == 2 and not res["incidents"] and DANIEL.split("@")[0] in res["stories"][0]["title"] + res["stories"][1]["title"]
    assert res["stories"][0]["start"] >= T0


@pytest.fixture
def registry(tmp_path):
    reg = StoreRegistry()
    reg.configure(tmp_path / "cases")
    yield reg
    reg.close_all()


def _stored(registry, events, findings):
    events = sorted(events, key=lambda e: e["id"])
    number = {e["id"]: i for i, e in enumerate(events, 1)}
    store = registry.get(str(uuid.uuid4()))
    writer = EventWriter(store, 1)
    for e in events:
        writer.add({k: v for k, v in e.items() if k != "id"})
    writer.flush()
    return store, [{**f, "refs": [number[r] for r in f["refs"]]} for f in findings]


def test_a_server_case_groups_the_same_and_counts_a_mark_over_the_whole_case(registry):
    events, findings = _web_intrusion()
    store, cited = _stored(registry, events, findings)
    res = stories_for_store(store, SETTINGS, cited, measures={})
    assert [len(i["stories"]) for i in res["incidents"]] == [6]
    # thirty other computers run the same file with no finding: the selection leaves them out, the count does not
    agent = [_service(100 + i, i, f"D-{i:02}", "Agent", "C:\\ProgramData\\agent.exe") for i in range(30)]
    two = [_service(1, 0, "A-01", "Agent", "C:\\ProgramData\\agent.exe"), _service(2, 60, "B-01", "Agent", "C:\\ProgramData\\agent.exe")]
    f = [finding("r", "critical", [1, 2], attack=["T1543.003"])]
    alone, cited = _stored(registry, two, f)
    assert len(stories_for_store(alone, SETTINGS, cited, measures={})["incidents"]) == 1
    fleet, cited = _stored(registry, [*two, *agent], f)
    assert not stories_for_store(fleet, SETTINGS, cited, measures={})["incidents"]
