"""Classify network connections from observed flow protocols without inventing transaction details."""

import pytest
from test_dns_ontology import export_connections
from test_network_transactions import halves, parse

TLS_TAGS = {"tls_ja3": "aabbcc", "tls_ja3s": "ddeeff", "tls_sni": "tls.example.com"}


def parse_flow(protocols, records=(), proto="tcp", **flow_fields):
    flow = {"id": 1, "dst": "9.9.9.9:443", "src": "10.0.0.1:5000", "proto": proto, **flow_fields}
    if protocols is not None:
        flow["protocols"] = protocols
    return parse(list(records), network={"flows": [flow], "requests": list(records)})


@pytest.mark.parametrize(
    ("proto", "protocols", "expected"),
    [
        ("tcp", ["tls"], "tls"),
        ("tcp", ["tls", "http"], "tls"),
        ("tcp", ["tls", "http2"], "tls"),
        ("tcp", ["tls", "https"], "tls"),
        ("tcp", None, None),
        ("tcp", [], None),
        ("tcp", "tls", None),
        ("tcp", ["https"], None),
        ("tcp", ["http"], None),
        ("tcp", ["smtp"], None),
        ("tcp", ["ftp"], None),
        ("udp", ["quic"], None),
        ("udp", ["tls"], None),
    ],
)
def test_connection_type_without_transaction_details(proto, protocols, expected):
    connections = export_connections(parse_flow(protocols, proto=proto))
    assert len(connections) == 1
    assert connections[0].get("connection_type") == expected
    assert not connections[0].get("http_details")
    assert not connections[0].get("dns_details")


def test_tls_fingerprints_alone_do_not_classify():
    dr = parse_flow(["smtp"], **TLS_TAGS)
    assert export_connections(dr)[0].get("connection_type") is None


def test_tls_connection_keeps_tags_and_process():
    dr = parse_flow(["tls"], procid=1, pid=100, **TLS_TAGS)
    connection = export_connections(dr)[0]
    assert connection["connection_type"] == "tls"
    assert connection["process"]["pid"] == dr.ontology.get_processes()[0].pid
    assert {
        ("network.tls.ja3_hash", "aabbcc"),
        ("network.tls.ja3s_hash", "ddeeff"),
        ("network.tls.sni", "tls.example.com"),
    } <= set(dr.network_tags)


@pytest.mark.parametrize("protocol", ["http", "dns"])
def test_transaction_details_take_precedence_over_tls(protocol):
    request, response = halves(protocol)
    connection = export_connections(parse_flow(["tls"], [request, response]))[0]
    assert connection["connection_type"] == protocol
    assert connection[f"{protocol}_details"]


def test_repeated_http_over_tls_transactions_stay_distinct():
    records = [*halves("http", index=1), *halves("http", index=2)]
    connections = export_connections(parse_flow(["tls", "http2"], records))
    assert [c["connection_type"] for c in connections] == ["http", "http"]
    assert len({c["objectid"]["ontology_id"] for c in connections}) == 2


@pytest.mark.parametrize(
    "records",
    [
        [{"flow": 1, "http_request": {"method": "GET"}}],
        [halves("http")[1]],
    ],
    ids=["invalid-request", "response-without-request"],
)
def test_tls_flow_without_usable_transaction_falls_back_to_tls(records):
    dr = parse_flow(["tls", "http"], records)
    connection = export_connections(dr)[0]
    assert connection["connection_type"] == "tls"
    assert not connection.get("http_details")
    assert dr.http_evidence == records
