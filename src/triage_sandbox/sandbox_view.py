"""Adapt one behavioral task's normalized evidence to Assemblyline's native SANDBOX section.

The UI item models differ from the ontology: network connections and signatures
name their processes by PID, where the ontology keeps ObjectIDs and sessions. A
view therefore covers exactly one task, and PIDs are never renumbered; the UI
cannot tell apart instances that reused one, which the caller has to disclose.

The view carries no heuristic and is display only; the signature sections keep
the scored evidence.
"""

from typing import Any, cast

from assemblyline_v4_service.common.result import (
    ResultSandboxSection,
    SandboxAnalysisMetadata,
    SandboxAttackItem,
    SandboxMachineMetadata,
    SandboxNetflowItem,
    SandboxNetworkDNS,
    SandboxNetworkHTTP,
    SandboxProcessItem,
    SandboxSignatureItem,
)

from .report import DynamicReport

# Display bounds: reports can hold hundreds of thousands of flows, which no result page can use.
MAX_VIEW_PROCESSES = 1000
MAX_VIEW_CONNECTIONS = 500
MAX_VIEW_DESCRIPTION = 1024
MAX_VIEW_COMMAND_LINE = 4096
MAX_VIEW_HEADER = 1024
MAX_REUSED_PID_LINES = 20

_SOURCE = "Triage"


def _iso(value: str | None) -> str | None:
    """Convert the helper's naive UTC time to ISO 8601, so browsers do not read it as local time.

    Only milliseconds are guaranteed to parse in every browser, and Triage reports no finer offsets.
    """
    return f"{value[:23].replace(' ', 'T')}Z" if value else None


def _truncate(value: Any, limit: int) -> Any:
    """Bound a displayed string."""
    if isinstance(value, str) and len(value) > limit:
        return f"{value[:limit]}..."
    return value


def _headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    return {name: _truncate(value, MAX_VIEW_HEADER) for name, value in (headers or {}).items()}


def reused_pid_lines(task: DynamicReport) -> list[str]:
    """Name the process instances that the PID-keyed view cannot tell apart."""
    instances: dict[Any, list[str]] = {}
    for row in task.process_rows:
        instances.setdefault(row["PID"], []).append(f"#{row['Process']}")
    reused = [(pid, procids) for pid, procids in instances.items() if len(procids) > 1]
    if not reused:
        return []
    lines = [
        "PID reuse: the execution view identifies processes by PID, so instances sharing one are combined "
        "or only partly shown there. The process tree lists them separately, but its signatures and connection "
        "counts are matched by PID too; signature indicators identify the instance."
    ]
    lines.extend(f"PID {pid}: process instances {', '.join(ids)}" for pid, ids in reused[:MAX_REUSED_PID_LINES])
    if len(reused) > MAX_REUSED_PID_LINES:
        lines.append(f"{len(reused) - MAX_REUSED_PID_LINES} more reused PID(s) not listed.")
    return lines


def _process_item(process: dict[str, Any]) -> SandboxProcessItem:
    return SandboxProcessItem(
        image=process["image"],
        start_time=cast(str, _iso(process["start_time"])),
        end_time=_iso(process.get("end_time")),
        pid=process["pid"],
        ppid=process["ppid"],
        command_line=_truncate(process.get("command_line"), MAX_VIEW_COMMAND_LINE),
        sources=[_SOURCE],
    )


def _netflow_item(connection: dict[str, Any]) -> SandboxNetflowItem:
    http = connection.get("http_details")
    dns = connection.get("dns_details")
    process = connection.get("process")
    return SandboxNetflowItem(
        destination_ip=connection.get("destination_ip"),
        destination_port=connection.get("destination_port"),
        transport_layer_protocol=connection.get("transport_layer_protocol"),
        direction=connection.get("direction"),
        process=process["pid"] if process else None,
        sources=[_SOURCE],
        source_ip=connection.get("source_ip"),
        source_port=connection.get("source_port"),
        time_observed=_iso(connection["objectid"].get("time_observed")),
        connection_type=connection.get("connection_type"),
        http_details=SandboxNetworkHTTP(
            request_uri=http["request_uri"],
            request_method=http.get("request_method"),
            request_headers=_headers(http.get("request_headers")),
            response_headers=_headers(http.get("response_headers")),
            response_status_code=http.get("response_status_code"),
            response_content_mimetype=http.get("response_content_mimetype"),
        )
        if http
        else None,
        dns_details=SandboxNetworkDNS(
            domain=dns["domain"],
            lookup_type=dns["lookup_type"],
            resolved_ips=dns.get("resolved_ips"),
            resolved_domains=dns.get("resolved_domains"),
        )
        if dns
        else None,
    )


def _signature_pids(task: DynamicReport, processes: list[Any], signatures: list[Any]) -> list[int]:
    """Name the PIDs a signature is about, given every ontology record carrying its name."""
    name = signatures[0].name
    # A crash report's source is the reporting process, so only a resolved crash target is named.
    if name == "program_crash":
        crashed = task.crashed_processes.get(name, [])
        return list(dict.fromkeys(cast(Any, p).pid for p in crashed))
    pids = {p.objectid.guid: p.pid for p in processes}
    sources = (a.source.guid for s in signatures for a in s.attributes or [])
    return list(dict.fromkeys(pids[guid] for guid in sources if guid in pids))


def view_signatures(task: DynamicReport) -> list[list[Any]]:
    """Group ontology signature records by identity: a repeated config rule is one finding."""
    grouped: dict[str, list[Any]] = {}
    for signature in cast(list[Any], task.ontology.get_signatures()):
        grouped.setdefault(signature.objectid.tag, []).append(signature)
    return list(grouped.values())


def _signature_item(signature: Any, pids: list[int], description: str | None) -> SandboxSignatureItem:
    return SandboxSignatureItem(
        name=signature.name,
        type=signature.type,
        classification=signature.classification,
        sources=[_SOURCE],
        attacks=[
            SandboxAttackItem(attack["attack_id"], attack["pattern"], attack["categories"])
            for attack in signature.attacks or []
        ],
        malware_families=signature.malware_families,
        description=_truncate(description, MAX_VIEW_DESCRIPTION),
        pid=pids,
        score=signature.score,
    )


def _bounded_processes(processes: list[Any], referenced: set[int]) -> list[Any]:
    """Keep processes that shown evidence refers to first when bounding, preserving report order."""
    ranked = sorted(range(len(processes)), key=lambda i: processes[i].pid not in referenced)
    return [processes[i] for i in sorted(ranked[:MAX_VIEW_PROCESSES])]


def _bounded_connections(connections: list[Any]) -> list[Any]:
    """Keep connections with protocol details first when bounding, preserving report order."""
    if len(connections) <= MAX_VIEW_CONNECTIONS:
        return connections
    ranked = sorted(
        range(len(connections)),
        key=lambda i: not (connections[i].http_details or connections[i].dns_details),
    )
    return [connections[i] for i in sorted(ranked[:MAX_VIEW_CONNECTIONS])]


def build_sandbox_view(task: DynamicReport, title: str) -> tuple[ResultSandboxSection | None, list[str]]:
    """Build the correlated process, netflow and signature view of one task.

    Returns no section when the task has none of the three, together with notes
    about evidence the view leaves out.
    """
    processes = cast(list[Any], task.ontology.get_processes())
    connections = cast(list[Any], task.ontology.get_network_connections())
    signatures = view_signatures(task)
    if not (processes or connections or signatures):
        return None, []

    section = ResultSandboxSection(title)
    (sandbox,) = (cast(Any, s).as_primitives() for s in task.ontology.get_sandboxes())
    metadata = sandbox["analysis_metadata"]
    section.set_analysis_information(
        sandbox_name=sandbox["sandbox_name"],
        sandbox_version=sandbox["sandbox_version"],
        analysis_metadata=SandboxAnalysisMetadata(
            task_id=metadata["task_id"],
            start_time=cast(str, _iso(metadata["start_time"])),
            end_time=_iso(metadata["end_time"]),
            machine_metadata=SandboxMachineMetadata(
                **{key: metadata["machine_metadata"].get(key) for key in ("platform", "version", "architecture")}
            ),
        ),
    )
    netflows = [_netflow_item(c.as_primitives()) for c in _bounded_connections(connections)]
    items = [
        _signature_item(
            group[0], _signature_pids(task, processes, group), task.signature_descriptions.get(group[0].name)
        )
        for group in signatures
    ]
    referenced = {n.process for n in netflows if n.process is not None}.union(*(item.pid for item in items))
    for process in _bounded_processes(processes, referenced):
        section.add_process(_process_item(process.as_primitives()))
    section.add_network_connections(netflows)
    section.add_signatures(items)

    notes = [
        f"{len(items) - limit} more {noun}(s) not shown in the execution view; {elsewhere}."
        for items, limit, noun, elsewhere in (
            (processes, MAX_VIEW_PROCESSES, "process instance", "the process tree lists them"),
            (connections, MAX_VIEW_CONNECTIONS, "network connection", "the ontology keeps every connection"),
        )
        if len(items) > limit
    ]
    return section, notes
