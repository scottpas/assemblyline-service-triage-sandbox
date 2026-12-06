"""Result construction on connection-heavy reports: bounded work, unchanged evidence."""

import json
from typing import Any

import pytest
from assemblyline_service_utilities.common.dynamic_service_helper import (
    OntologyResults,
    extract_iocs_from_text_blob,
)
from assemblyline_v4_service.common.result import ResultTableSection
from conftest import SAMPLE_ID, build_report

from triage_sandbox import service

CHUNK_CHARS = 600


def _network(count: int = 12) -> dict[str, Any]:
    return {
        "flows": [
            {
                "id": i,
                "src": f"10.127.0.103:{49000 + i}",
                "dst": f"93.184.{i}.7:80",
                "proto": "tcp",
                "domain": f"host{i}.example.com" if i else "WINGUEST",
                "tls_sni": f"sni{i}.example.org",
            }
            for i in range(count)
        ],
        "requests": [
            {
                "flow": i,
                "index": 0,
                "http_request": {
                    "url": f"http://host{i}.example.com/path/{i}.php",
                    "method": "GET",
                    "headers": [f"Referer: http://ref{i}.example.net/from/{i}"],
                },
            }
            for i in range(count)
        ],
        "ips": {f"45.33.{i}.9": {"cc": "US"} for i in range(count)},
    }


def _walk(section):
    yield section
    for sub in section.subsections:
        yield from _walk(sub)


def _execute(triage_service, make_request, requests_mock, tmp_path, network: dict[str, Any] | None):
    report = build_report("behavioral1")
    report["network"] = network
    requests_mock.get(
        f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/behavioral1/report_triage.json", text=json.dumps(report)
    )
    triage_service._working_directory = str(tmp_path)
    request = make_request()
    triage_service.execute(request)
    root = request.result.sections[0]
    task = next(s for s in root.subsections if s.title_text.startswith("Task: behavioral1"))
    return task


def _iocs(task):
    return next(s for s in _walk(task) if s.title_text == "Network IOCs")


def _whole_blob_tags(network: dict[str, Any]) -> dict[str, set[str]]:
    section = ResultTableSection("Network IOCs")
    extract_iocs_from_text_blob(blob=json.dumps(network), result_section=section)
    return {tag_type: set(values) for tag_type, values in section.tags.items()}


def test_network_iocs_are_extracted_in_bounded_pieces(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    sizes: list[int] = []

    def spy(blob, result_section, **kwargs):
        sizes.append(len(blob))
        extract_iocs_from_text_blob(blob=blob, result_section=result_section, **kwargs)

    monkeypatch.setattr(service, "IOC_CHUNK_CHARS", CHUNK_CHARS)
    monkeypatch.setattr(service, "extract_iocs_from_text_blob", spy)
    network = _network()

    _execute(triage_service, make_request, requests_mock, tmp_path, network)

    # The wrapping key and separators add a little to the record budget.
    assert max(sizes) < CHUNK_CHARS * 1.2


@pytest.mark.parametrize("chunk_chars", [1, CHUNK_CHARS, 1_000_000])
def test_chunked_extraction_matches_whole_report_extraction(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch, chunk_chars
):
    monkeypatch.setattr(service, "IOC_CHUNK_CHARS", chunk_chars)
    network = _network()
    network["domains"] = []
    network["note"] = "see http://scalar.example.com/value"

    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, network))

    expected = _whole_blob_tags(network)
    expected.setdefault("network.tls.sni", set()).update(f"sni{i}.example.org" for i in range(12))
    expected["network.dynamic.domain"].update(f"host{i}.example.com" for i in range(1, 12))
    assert {tag_type: set(values) for tag_type, values in section.tags.items()} == expected
    # Tagged values are not repeated as rows; only the hostname AL cannot tag is listed.
    assert json.loads(section.body) == [{"ioc_type": "hostname", "ioc": "WINGUEST"}]
    assert not section.subsections


def test_network_without_iocs_gives_an_empty_table(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path
):
    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, {}))

    assert not section.body
    assert not section.tags
    assert not section.subsections


def test_process_tree_is_built_without_walking_network_connections(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    linked: list[int] = []
    convert = OntologyResults._convert_events_dict_to_tree

    def spy(events_dict: dict[str, Any]):
        linked.append(sum("process" in event for event in events_dict.values()))
        return convert(events_dict)

    monkeypatch.setattr(OntologyResults, "_convert_events_dict_to_tree", staticmethod(spy))
    report = build_report("behavioral1")

    _execute(triage_service, make_request, requests_mock, tmp_path, report["network"])

    assert linked and not any(linked)


def test_process_tree_failure_leaves_connections_in_place(monkeypatch):
    from triage_sandbox.report import _SandboxOntology

    ontology = _SandboxOntology(service_name="TriageSandbox")
    connections: list[Any] = [object()]
    ontology.netflows = connections

    def fail(self, *args, **kwargs):
        raise RuntimeError("tree")

    monkeypatch.setattr(OntologyResults, "get_process_tree_result_section", fail)

    with pytest.raises(RuntimeError):
        ontology.get_process_tree_result_section()
    assert ontology.netflows is connections


def _ioc_sections(triage_service, make_request, requests_mock, tmp_path, addresses=(200, 200)):
    """Both tasks' Network IOCs sections, for networks sharing domains but not addresses."""
    for number, task_id in enumerate(("behavioral1", "behavioral2")):
        report = build_report(task_id)
        report["network"] = _network() if addresses[number] else {}
        if addresses[number]:
            report["network"]["ips"] = {f"45.{33 + number}.{i}.9": {"cc": "US"} for i in range(addresses[number])}
        requests_mock.get(
            f"https://api.tria.ge/v0/samples/{SAMPLE_ID}/{task_id}/report_triage.json", text=json.dumps(report)
        )
    triage_service._working_directory = str(tmp_path)
    request = make_request()
    triage_service.execute(request)
    return [s for s in _walk(request.result.sections[0]) if s.title_text == "Network IOCs"]


def _tag_values(sections) -> set[tuple[str, str]]:
    return {(tag_type, value) for s in sections for tag_type, values in s.tags.items() for value in values}


def test_ioc_tag_limit_applies_to_the_whole_result_and_states_omissions(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    full = _ioc_sections(triage_service, make_request, requests_mock, tmp_path)
    every = _tag_values(full)
    limit = len(every) - 40
    monkeypatch.setattr(service, "MAX_IOC_TAGS", limit)

    limited = _ioc_sections(triage_service, make_request, requests_mock, tmp_path)

    kept = _tag_values(limited)
    assert len(kept) == limit
    assert kept < every
    # Only the largest type is cut, and both tasks keep addresses of their own.
    assert {t for t, _ in every - kept} == {"network.dynamic.ip"}
    for number, section in enumerate(limited):
        assert any(ip.startswith(f"45.{33 + number}.") for ip in section.tags["network.dynamic.ip"])
    for before, after in zip(full, limited):
        (note,) = after.subsections
        assert note.title_text == "Tags omitted"
        dropped = len(_tag_values([before])) - len(_tag_values([after]))
        assert f"{dropped} network.dynamic.ip value(s)" in note.body


def test_task_that_loses_no_tag_carries_no_note(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    full = _ioc_sections(triage_service, make_request, requests_mock, tmp_path, addresses=(200, 0))
    monkeypatch.setattr(service, "MAX_IOC_TAGS", len(_tag_values(full)) - 40)

    first, second = _ioc_sections(triage_service, make_request, requests_mock, tmp_path, addresses=(200, 0))

    assert [note.title_text for note in first.subsections] == ["Tags omitted"]
    assert not second.subsections
    assert second.tags == full[1].tags


def test_ioc_tags_within_the_limit_are_all_kept(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    full = _ioc_sections(triage_service, make_request, requests_mock, tmp_path)
    monkeypatch.setattr(service, "MAX_IOC_TAGS", len(_tag_values(full)))

    limited = _ioc_sections(triage_service, make_request, requests_mock, tmp_path)

    assert [s.tags for s in limited] == [s.tags for s in full]
    assert not any(s.subsections for s in limited)


def test_ioc_tag_limit_keeps_request_and_protocol_values_first(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    # Bulk addresses sort ahead of the three that have a request or a protocol behind them.
    network: dict[str, Any] = {
        "flows": [
            {"id": i, "src": "10.127.0.103:49000", "dst": f"23.45.{i}.9:9001", "proto": "tcp"} for i in range(10, 60)
        ]
        + [
            {"id": 1, "src": "10.127.0.103:49001", "dst": "93.184.216.34:80", "proto": "tcp"},
            {"id": 2, "src": "10.127.0.103:49002", "dst": "93.184.216.35:443", "proto": "tcp", "protocols": ["tls"]},
            {
                "id": 4,
                "src": "10.127.0.103:49003",
                "dst": "93.184.217.0:443",
                "proto": "tcp",
                "protocols": ["tls"],
                "domain": "93.184.217.0",
            },
        ],
        "requests": [
            {"flow": 1, "index": 0, "http_request": {"url": "http://93.184.216.34/a", "method": "GET"}},
            {"flow": 3, "index": 0, "dns_response": {"ip": ["93.184.216.36"]}},
        ],
    }
    monkeypatch.setattr(service, "MAX_IOC_TAGS", 12)

    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, network))

    assert {"93.184.216.34", "93.184.216.35", "93.184.216.36", "93.184.217.0"} <= set(
        section.tags["network.dynamic.ip"]
    )
    assert any(ip.startswith("23.45.") for ip in section.tags["network.dynamic.ip"])
    assert [note.title_text for note in section.subsections] == ["Tags omitted"]


def test_report_with_null_network_still_gives_a_result(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path
):
    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, None))

    assert not section.tags


def test_null_network_lists_split_to_nothing():
    assert service._split_by_evidence({"flows": None, "requests": None}) == (
        {"requests": [], "flows": []},
        {"flows": []},
    )


def test_non_text_flow_values_are_not_tagged_and_do_not_fail(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path
):
    network = _network(2)
    network["flows"][1].update(protocols=["tls"], domain=["a.example.com"], tls_sni=["b.example.com"])

    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, network))

    assert all(isinstance(value, str) for values in section.tags.values() for value in values)
    assert {"sni0.example.org"} <= set(section.tags["network.tls.sni"])


def test_ioc_tag_limit_keeps_tls_values_of_identified_protocols_first(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, monkeypatch
):
    flow = {"src": "10.127.0.103:49000", "dst": "93.184.216.34:443", "proto": "tcp"}
    network: dict[str, Any] = {
        "flows": [{**flow, "id": i, "tls_sni": f"a{i}.example.org", "tls_ja3": f"{i:032x}"} for i in range(10, 20)]
        + [{**flow, "id": 1, "protocols": ["tls"], "tls_sni": "z.example.org", "tls_ja3": "f" * 32}]
    }
    monkeypatch.setattr(service, "MAX_IOC_TAGS", 7)

    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, network))

    assert {"z.example.org"} <= set(section.tags["network.tls.sni"])
    assert "f" * 32 in section.tags["network.tls.ja3_hash"]
    (note,) = section.subsections
    assert note.body.startswith("The Network IOCs sections of this result are limited to 7 distinct tags")


@pytest.mark.parametrize(
    "requests",
    [["abc"], [[]], [{"flow": [1]}], [{"flow": 1, "index": 0, "dns_request": {"domains": ["a.example.co"]}}, "abc"]],
)
def test_malformed_request_records_do_not_fail_the_result(
    triage_service, mock_triage_api, make_request, requests_mock, tmp_path, requests
):
    network = _network(2)
    network["requests"] = requests

    section = _iocs(_execute(triage_service, make_request, requests_mock, tmp_path, network))

    assert "network.dynamic.ip" in section.tags


def test_flows_are_evidence_when_a_valid_request_names_them():
    flows = [{"id": 1}, {"id": 2}, {"id": 3, "protocols": ["tls"]}]
    network = {"flows": flows, "requests": [{"flow": 1}, "abc", {"flow": [2]}, {"flow": 9}]}

    evidence, rest = service._split_by_evidence(network)

    assert evidence["flows"] == [flows[0], flows[2]]
    assert rest["flows"] == [flows[1]]
    assert evidence["requests"] == network["requests"]


def test_requests_that_are_not_a_list_name_no_flows():
    flows = [{"id": 1}]

    evidence, rest = service._split_by_evidence({"flows": flows, "requests": {"flow": 1}})

    assert evidence["flows"] == []
    assert rest["flows"] == flows


def test_ioc_tag_limit_reserves_room_for_backed_values_of_one_type(monkeypatch):
    monkeypatch.setattr(service, "MAX_IOC_TAGS", 10)
    section = ResultTableSection("Network IOCs")
    ips = [f"23.45.{i}.9" for i in range(8)]
    domains = [f"bulk{i}.example.com" for i in range(8)]
    section.tags["network.dynamic.ip"] = ips
    section.tags["network.dynamic.domain"] = domains
    backed = {("network.dynamic.ip", ip) for ip in ips}

    service._limit_ioc_tags([section], backed)

    assert set(section.tags["network.dynamic.ip"]) == set(ips)
    assert len(section.tags["network.dynamic.domain"]) == 2
