"""Native SANDBOX result sections: one correlated execution view per behavioral task."""

import json
from typing import Any

import pytest
from conftest import SAMPLE_ID, build_report, build_sample

from triage_sandbox import sandbox_view, service


def _walk(section):
    yield section
    for sub in section.subsections:
        yield from _walk(sub)


def _execute(triage_service, make_request, requests_mock, tmp_path, report: dict[str, Any] | None = None):
    if report is not None:
        requests_mock.get(
            f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/behavioral1/report_triage.json", text=json.dumps(report)
        )
    triage_service._working_directory = str(tmp_path)
    request = make_request()
    triage_service.execute(request)
    return request.result.sections[0]


def _task(root, task_id="behavioral1"):
    return next(s for s in root.subsections if s.title_text.startswith(f"Task: {task_id}"))


def _views(section):
    return [s for s in _walk(section) if s.body_format == "SANDBOX"]


def _body(section) -> dict[str, Any]:
    (view,) = _views(section)
    return json.loads(view.body)


def _lines(section) -> str:
    return "\n".join(s.body for s in _walk(section) if s.body_format == "TEXT" and s.body)


def _empty_evidence(report: dict[str, Any]) -> dict[str, Any]:
    report.update(processes=[], signatures=[], extracted=[], dumped=[], network={})
    return report


@pytest.fixture
def run(triage_service, make_request, mock_triage_api, tmp_path):
    def _run(report: dict[str, Any] | None = None):
        return _execute(triage_service, make_request, mock_triage_api, tmp_path, report)

    return _run


def test_each_task_has_its_own_view_with_task_identity(run):
    root = run()

    for task_id, pids in (("behavioral1", {2104, 2356}), ("behavioral2", {3104, 3356})):
        body = _body(_task(root, task_id))
        info = body["analysis_information"]
        assert info["analysis_metadata"]["task_id"] == f"{SAMPLE_ID}-{task_id}"
        assert info["analysis_metadata"]["start_time"] == "2024-02-02T23:56:27.000Z"
        assert info["analysis_metadata"]["end_time"] == "2024-02-02T23:59:09.000Z"
        assert info["analysis_metadata"]["machine_metadata"]["platform"] == "Windows"
        assert info["sandbox_version"] == "0.3.0"
        assert {p["pid"] for p in body["processes"]} == pids
        assert {c["process"] for c in body["network_connections"]} <= pids
    assert len(_views(root)) == 2


def test_view_correlates_processes_connections_and_signatures(run):
    report = build_report("behavioral1")
    report["signatures"] = [
        {
            "label": "injection",
            "score": 8,
            "desc": "Injects into another process",
            "ttp": ["T1055"],
            "tags": ["family:vidar"],
            "indicators": [{"procid": 1, "pid": 2104}, {"procid": 1, "pid": 2104, "ioc": "again"}],
        },
        {"label": "unattributed", "score": 3},
    ]
    report["extracted"] = []

    body = _body(_task(run(report)))

    parent, child = body["processes"]
    assert (parent["pid"], parent["ppid"], parent["sources"]) == (2104, 1220, ["Triage"])
    assert parent["start_time"] == "2024-02-02T23:56:27.154Z"
    assert parent["end_time"] == "2024-02-02T23:56:27.450Z"
    assert child["end_time"] is None
    assert child["command_line"] == "child.exe"
    assert [c["process"] for c in body["network_connections"]] == [2104, 2104]
    assert body["network_connections"][0]["time_observed"] == "2024-02-02T23:56:30.343Z"
    signatures = {s["name"]: s for s in body["signatures"]}
    injection = signatures["injection"]
    assert injection["pid"] == [2104]
    assert injection["score"] == 800
    assert injection["description"] == "Injects into another process"
    assert injection["classification"] == "TLP:CLEAR"
    assert injection["malware_families"] == ["VIDAR"]
    assert [a["attack_id"] for a in injection["attacks"]] == ["T1055"]
    assert signatures["unattributed"]["pid"] == []
    assert signatures["unattributed"]["description"] is None


def test_view_carries_network_details_and_unowned_connections(run):
    report = build_report("behavioral1")
    del report["network"]["flows"][1]["procid"]
    del report["network"]["flows"][1]["pid"]
    del report["network"]["flows"][1]["first_seen"]
    report["network"]["requests"] = [
        {
            "flow": 1,
            "index": 0,
            "dns_request": {"domains": ["a.example.co"], "questions": [{"name": "a.example.co", "type": "A"}]},
        },
        {"flow": 1, "index": 0, "dns_response": {"ip": ["93.184.216.34"]}},
        {"flow": 2, "index": 0, "http_request": {"url": "http://a.example.co/x", "method": "GET"}},
        {"flow": 2, "index": 0, "http_response": {"status": "200", "headers": ["Content-Type: text/html"]}},
    ]

    dns, http = _body(_task(run(report)))["network_connections"]

    assert dns["connection_type"] == "dns"
    assert dns["dns_details"]["domain"] == "a.example.co"
    assert dns["dns_details"]["resolved_ips"] == ["93.184.216.34"]
    assert http["process"] is None
    assert http["time_observed"] is None
    assert http["http_details"]["request_uri"] == "http://a.example.co/x"
    assert http["http_details"]["response_status_code"] == 200
    assert http["http_details"]["response_content_mimetype"] == "text/html"


def test_view_adds_no_heuristic_and_keeps_process_tags(run):
    task = _task(run())

    (view,) = _views(task)
    assert view.heuristic is None
    assert view.tags["dynamic.processtree_id"]
    assert "child.exe" in view.tags["dynamic.process.command_line"]
    # The helper tree is only needed when PIDs cannot identify instances.
    assert not [s for s in _walk(task) if s.body_format == "PROCESS_TREE"]
    assert "PID reuse" not in _lines(task)


def test_task_summary_counts_evidence(run):
    assert "2 process instance(s), 2 network connection(s), 7 signature(s)" in _lines(_task(run()))


def test_reused_pid_is_kept_and_disclosed(run):
    report = build_report("behavioral1")
    report["processes"][1]["pid"] = 2104

    task = _task(run(report))

    assert [p["pid"] for p in _body(task)["processes"]] == [2104, 2104]
    assert "PID 2104: process instances #1, #2" in _lines(task)
    assert "its signatures and connection counts are matched by PID" in _lines(task)
    assert [s for s in _walk(task) if s.body_format == "PROCESS_TREE"]


def test_reused_pid_notes_are_bounded(run, monkeypatch):
    monkeypatch.setattr(sandbox_view, "MAX_REUSED_PID_LINES", 1)
    report = build_report("behavioral1")
    report["processes"] = [
        {"procid": n, "pid": pid, "ppid": 1, "image": "a.exe", "cmd": "a", "started": n}
        for n, pid in enumerate((10, 10, 20, 20), 1)
    ]

    lines = _lines(_task(run(report)))

    assert "PID 10: process instances #1, #2" in lines
    assert "PID 20:" not in lines
    assert "1 more reused PID(s)" in lines


def test_large_views_are_bounded_and_say_so(run, monkeypatch):
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_PROCESSES", 1)
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_CONNECTIONS", 1)
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_DESCRIPTION", 5)
    report = build_report("behavioral1")
    # The connection with protocol details is listed after the plain one.
    report["network"]["requests"] = [{"flow": 2, "index": 0, "http_request": {"url": "http://a.example.co/x"}}]

    task = _task(run(report))
    body = _body(task)

    assert len(body["processes"]) == 1
    assert [c["connection_type"] for c in body["network_connections"]] == ["http"]
    assert next(s for s in body["signatures"] if s["name"] == "fabookie")["description"] == "famil..."
    lines = _lines(task)
    assert "1 more process instance(s) not shown in the execution view; the process tree lists them." in lines
    assert "1 more network connection(s) not shown in the execution view; the ontology keeps every connection." in lines
    # Tags still cover every process, including those left out of the view.
    assert "child.exe" in _views(task)[0].tags["dynamic.process.command_line"]


@pytest.mark.parametrize("kind", ["network", "signatures"])
def test_processless_task_keeps_a_view(run, kind):
    report = build_report("behavioral1")
    evidence = report[kind]
    _empty_evidence(report)[kind] = evidence

    body = _body(_task(run(report)))

    assert body["processes"] == []
    assert body["network_connections" if kind == "network" else "signatures"]


def test_task_without_evidence_has_summary_instead_of_empty_view(run):
    task = _task(run(_empty_evidence(build_report("behavioral1"))))

    assert not _views(task)
    assert "No process, network or signature evidence" in _lines(task)


def test_incomplete_task_is_marked(run):
    report = build_report("behavioral1")
    del report["processes"][1]["started"]

    root = run(report)

    assert "incomplete; see Analysis completeness" in _lines(_task(root))
    assert "incomplete; see Analysis completeness" not in _lines(_task(root, "behavioral2"))
    assert len(_body(_task(root))["processes"]) == 1


def test_multiple_targets_stay_in_separate_views(run, mock_triage_api):
    report = build_report("behavioral2", family="vidar")
    report["task"]["target"] = "second.exe"
    mock_triage_api.get(
        f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/behavioral2/report_triage.json", text=json.dumps(report)
    )
    first = build_report("behavioral1")
    first["task"]["target"] = "first.exe"

    root = run(first)

    for task_id, target, pid in (("behavioral1", "first.exe", 2104), ("behavioral2", "second.exe", 3104)):
        (view,) = _views(_task(root, task_id))
        assert target in view.title_text
        assert pid in {p["pid"] for p in json.loads(view.body)["processes"]}


def test_repeated_config_rule_is_one_signature(run):
    report = build_report("behavioral1")
    report["signatures"] = []
    report["extracted"] = [
        {"config": {"family": "vidar", "rule": "Vidar", "c2": [f"http://{n}.example/"]}, "resource": resource}
        for n, resource in enumerate(
            (
                "behavioral1/memory/2356-behavioral1-0x6B280000-memory.dmp",
                "behavioral1/files/0x1-2-behavioral1.dat",
                "x",
            )
        )
    ]

    task = _task(run(report))

    (signature,) = _body(task)["signatures"]
    assert sorted(signature["pid"]) == [2104, 2356]
    assert "1 signature(s)" in _lines(task)


def test_program_crash_names_the_crashed_process(run):
    report = build_report("behavioral1")
    report["signatures"] = [{"label": "program_crash", "score": 3, "indicators": [{"procid": 2, "procid_target": 1}]}]
    report["extracted"] = []

    (signature,) = _body(_task(run(report)))["signatures"]

    assert signature["pid"] == [2104]


@pytest.mark.parametrize("target", [{}, {"procid_target": 99}])
def test_program_crash_without_a_known_target_names_no_process(run, target):
    report = build_report("behavioral1")
    # The indicator's own process is the crash reporter, not the process that crashed.
    report["signatures"] = [{"label": "program_crash", "score": 3, "indicators": [{"procid": 2, **target}]}]
    report["extracted"] = []

    (signature,) = _body(_task(run(report)))["signatures"]

    assert signature["pid"] == []


def test_unsaved_evidence_text_marks_the_task_incomplete(
    triage_service, make_request, mock_triage_api, tmp_path, monkeypatch
):
    monkeypatch.setattr(service, "MAX_INLINE_TEXT", 5)
    report = build_report("behavioral1")
    report["extracted"] = [{"ransom_note": {"family": "locky", "note": "pay the ransom"}}]
    mock_triage_api.get(
        f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/behavioral1/report_triage.json", text=json.dumps(report)
    )
    triage_service._working_directory = str(tmp_path)
    request = make_request()
    request.add_supplementary.side_effect = OSError("disk full")

    triage_service.execute(request)

    root = request.result.sections[0]
    assert "incomplete; see Analysis completeness" in _lines(_task(root))
    assert "Task behavioral1: Ransom note text: complete text could not be retained." in _lines(root)
    assert "incomplete; see Analysis completeness" not in _lines(_task(root, "behavioral2"))


@pytest.mark.parametrize("source", ["status", "errors"])
def test_task_failure_marks_the_task_incomplete(run, mock_triage_api, source):
    report = _empty_evidence(build_report("behavioral1"))
    if source == "errors":
        report["errors"] = [{"reason": "agent lost"}]
    else:
        sample = build_sample()
        sample["tasks"][1]["status"] = "failed"
        mock_triage_api.get(f"https://api.tria.ge/v0/samples/{SAMPLE_ID}", text=json.dumps(sample))

    root = run(report)

    assert "incomplete; see Analysis completeness" in _lines(_task(root))
    assert "incomplete; see Analysis completeness" not in _lines(_task(root, "behavioral2"))


def test_artifact_failure_marks_the_task_incomplete(triage_service, make_request, mock_triage_api, tmp_path):
    for task_id, status in (("behavioral1", 500), ("behavioral2", 200)):
        mock_triage_api.get(
            f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/{task_id}/dump.pcapng", status_code=status, text="{}"
        )
    triage_service._working_directory = str(tmp_path)
    request = make_request(extract_pcap=True)

    triage_service.execute(request)

    root = request.result.sections[0]
    assert "incomplete; see Analysis completeness" in _lines(_task(root))
    assert "incomplete; see Analysis completeness" not in _lines(_task(root, "behavioral2"))


def test_bounded_view_keeps_processes_that_carry_evidence(run, monkeypatch):
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_PROCESSES", 2)
    report = build_report("behavioral1")
    report["processes"] = [
        {"procid": n, "pid": n * 10, "ppid": 1, "image": "a.exe", "cmd": "a", "started": n} for n in range(1, 6)
    ]
    report["signatures"] = [{"label": "late", "score": 3, "indicators": [{"procid": 5}]}]
    report["extracted"] = []
    report["network"]["flows"] = [{**report["network"]["flows"][0], "procid": 4, "pid": 40}]

    body = _body(_task(run(report)))

    assert [p["pid"] for p in body["processes"]] == [40, 50]


def test_long_command_lines_and_headers_are_truncated_in_the_view(run, monkeypatch):
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_COMMAND_LINE", 4)
    monkeypatch.setattr(sandbox_view, "MAX_VIEW_HEADER", 3)
    report = build_report("behavioral1")
    report["network"]["requests"] = [
        {"flow": 2, "index": 0, "http_request": {"url": "http://a.example.co/x", "headers": ["User-Agent: abcdef"]}},
        {"flow": 2, "index": 0, "http_response": {"status": "200", "headers": ["Set-Cookie: abcdef", "Set-Cookie: x"]}},
    ]

    body = _body(_task(run(report)))

    assert body["processes"][1]["command_line"] == "chil..."
    (http,) = (c["http_details"] for c in body["network_connections"] if "http_details" in c)
    assert list(http["request_headers"].values()) == ["abc..."]
    assert list(http["response_headers"].values()) == ['["a...']


def test_long_process_list_keeps_the_tree(run, monkeypatch):
    monkeypatch.setattr(service, "MAX_TABLE_ROWS", 1)

    assert [s for s in _walk(_task(run())) if s.body_format == "PROCESS_TREE"]
