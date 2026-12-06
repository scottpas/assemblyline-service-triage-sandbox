import hashlib
import json
import os
from collections.abc import Callable, Iterable, Iterator, Mapping
from itertools import zip_longest
from typing import Any, cast

from assemblyline.odm.models.ontology.results import NetworkConnection as NetworkConnectionModel
from assemblyline.odm.models.ontology.results import Process as ProcessModel
from assemblyline.odm.models.ontology.results import Sandbox as SandboxModel
from assemblyline.odm.models.ontology.results import Signature as SignatureModel
from assemblyline.odm.models.ontology.results.malware_config import MalwareConfig
from assemblyline_service_utilities.common.dynamic_service_helper import OntologyResults, extract_iocs_from_text_blob
from assemblyline_service_utilities.common.tag_helper import add_tag
from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import (
    ProcessItem,
    Result,
    ResultProcessTreeSection,
    ResultSection,
    ResultTableSection,
    ResultURLSection,
    TableRow,
)
from retrying import RetryError, retry

from .client import DEFAULT_ROOT_URL, ServerError, TriageClient
from .constants import SUPPORTED_FILE_TYPES
from .evidence import ExtractedEvidence
from .report import (
    DynamicReport,
    TriageResult,
    _filter_config,
    _indicator_row,
    _indicator_text,
    _is_static_yara_resource,
    _normalize_registry_key,
    _process_ref,
    resolve_attack_id,
)
from .sandbox_view import build_sandbox_view, reused_pid_lines, view_signatures

_PROCESS_MODEL_FIELDS = frozenset(ProcessModel.fields())
# Inline row limit for evidence tables; the ontology keeps every record.
MAX_TABLE_ROWS = 100
# Distinct tags of all Network IOCs sections in a result. Assemblyline caches a submission summary
# holding every tag, at roughly 300 bytes each, in one Elasticsearch document. Past the
# default 100 MB request limit the summary and report requests fail.
MAX_IOC_TAGS = 50_000
# Serialized network data handed to the IOC extractor at a time, as its run time grows much
# faster than its input. Only a single record larger than this is passed in a bigger piece.
IOC_CHUNK_CHARS = 20_000
# Inline character limit for recovered text; longer text is kept as a supplementary file.
MAX_INLINE_TEXT = 4096


def _link_section(url: str) -> ResultURLSection:
    """A clickable link to a Triage web UI page."""
    section = ResultURLSection("Sandbox Link")
    section.add_url(url, name=url)
    return section


def _bounded_table(title: str, rows: list[dict[str, Any]], noun: str) -> ResultTableSection:
    """Render at most MAX_TABLE_ROWS rows, without columns that are empty in every row,
    and state how many rows were left out."""
    section = ResultTableSection(title_text=title, auto_collapse=True)
    columns = [key for key in rows[0] if any(row[key] not in ("", None) for row in rows)]
    for row in rows[:MAX_TABLE_ROWS]:
        section.add_row(TableRow(**{key: row[key] for key in columns}))
    if len(rows) > MAX_TABLE_ROWS:
        section.add_subsection(
            ResultSection("Rows omitted", body=f"{len(rows) - MAX_TABLE_ROWS} more {noun}(s) not shown.")
        )
    return section


def _network_chunks(network: dict[str, Any]) -> Iterator[str]:
    """Serialize a task's network data in pieces of about IOC_CHUNK_CHARS, never splitting
    a list element or mapping entry. Each piece keeps the key its records came from."""
    for key, value in network.items():
        if not isinstance(value, (dict, list)):
            yield json.dumps({key: value})
            continue
        records = list(value.items()) if isinstance(value, dict) else value
        start = size = 0
        for end, record in enumerate(records):
            length = len(json.dumps(record))
            if end > start and size + length > IOC_CHUNK_CHARS:
                yield json.dumps({key: type(value)(records[start:end])})
                start, size = end, 0
            size += length
        if records:
            yield json.dumps({key: type(value)(records[start:])})


def _split_by_evidence(network: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Separate the requests, and the flows that carry one or an identified protocol,
    from the rest of a task's network data."""
    requests = network.get("requests") or []
    # Malformed records still reach the extractor; they only name no flow.
    records = requests if isinstance(requests, list) else []
    requested = {
        record["flow"] for record in records if isinstance(record, dict) and isinstance(record.get("flow"), int | str)
    }
    evidence: dict[str, Any] = {"requests": requests, "flows": []}
    rest: dict[str, Any] = {key: value for key, value in network.items() if key != "requests"}
    rest["flows"] = []
    for flow in network.get("flows") or []:
        (evidence if flow.get("protocols") or flow.get("id") in requested else rest)["flows"].append(flow)
    return evidence, rest


def _network_ioc_section(task: DynamicReport) -> tuple[ResultTableSection, set[tuple[str, str]]]:
    """Tag every network IOC of one task, tabulating only the hostnames that cannot be
    tagged. Also return the tags backed by requests or identified protocols."""
    found: dict[str, set[str]] = {}
    evidence, rest = _split_by_evidence(task.network or {})
    # Report values of other types cannot be tags.
    flow_tags = [(tag_type, value) for tag_type, value in task.network_tags if isinstance(value, str)]
    # Some flow values, such as TLS fingerprints, are tagged only from the flow, not by the extractor.
    evidence_values = {
        value
        for flow in evidence["flows"]
        for key in ("domain", "tls_sni", "tls_ja3", "tls_ja3s")
        if isinstance(value := flow.get(key), str)
    }
    backed = {(tag_type, value) for tag_type, value in flow_tags if value in evidence_values}
    for is_evidence, network in ((True, evidence), (False, rest)):
        for blob in _network_chunks(network):
            chunk = ResultTableSection(title_text="Network IOCs")
            extract_iocs_from_text_blob(blob=blob, result_section=chunk)
            for tag_type, values in chunk.tags.items():
                found.setdefault(tag_type, set()).update(values)
                if is_evidence:
                    backed.update((tag_type, value) for value in values)

    section = ResultTableSection(title_text="Network IOCs", auto_collapse=True)
    tags = {tag_type: dict.fromkeys(sorted(values)) for tag_type, values in found.items()}
    for tag_type, value in flow_tags:
        tags.setdefault(tag_type, {})[value] = None
    # Assigned whole: add_tag scans the existing values on every call.
    for tag_type, values in tags.items():
        section.tags[tag_type] = list(values)
    for hostname in dict.fromkeys(task.untagged_flow_domains):
        section.add_row(TableRow(ioc_type="hostname", ioc=hostname))
    return section, backed


def _fair_shares(totals: Mapping[str, int], limit: int) -> dict[str, int]:
    """Share a limit between types, smallest first, so no type crowds out another."""
    shares: dict[str, int] = {}
    for position, (name, total) in enumerate(sorted(totals.items(), key=lambda item: item[1])):
        shares[name] = min(total, limit // (len(totals) - position))
        limit -= shares[name]
    return shares


def _limit_ioc_tags(sections: list[ResultTableSection], backed: set[tuple[str, str]]) -> None:
    """Keep at most MAX_IOC_TAGS distinct tags across the tasks' Network IOCs sections,
    those in `backed` first, and state in each section how many of its values were left
    untagged."""
    distinct: dict[str, list[str]] = {}
    for tag_type in dict.fromkeys(tag_type for section in sections for tag_type in section.tags):
        # Take values from the tasks in turn, so that a cut falls on all of them.
        turns = zip_longest(*(section.tags.get(tag_type, []) for section in sections))
        values = dict.fromkeys(value for turn in turns for value in turn if value is not None)
        distinct[tag_type] = sorted(values, key=lambda value: (tag_type, value) not in backed)
    totals = {tag_type: len(values) for tag_type, values in distinct.items()}
    if sum(totals.values()) <= MAX_IOC_TAGS:
        return
    # Backed values are reserved first, then the rest of the limit is shared out.
    backed_totals = {
        tag_type: sum((tag_type, value) in backed for value in values) for tag_type, values in distinct.items()
    }
    shares = _fair_shares(backed_totals, MAX_IOC_TAGS)
    others = _fair_shares(
        {tag_type: totals[tag_type] - backed_totals[tag_type] for tag_type in totals},
        MAX_IOC_TAGS - sum(shares.values()),
    )
    shares = {tag_type: shares[tag_type] + others[tag_type] for tag_type in shares}
    kept = {tag_type: set(values[: shares[tag_type]]) for tag_type, values in distinct.items()}
    for section in sections:
        omitted: dict[str, int] = {}
        for tag_type, values in list(section.tags.items()):
            section.tags[tag_type] = [value for value in values if value in kept[tag_type]]
            if len(section.tags[tag_type]) < len(values):
                omitted[tag_type] = len(values) - len(section.tags[tag_type])
        if omitted:
            counts = ", ".join(f"{number} {tag_type} value(s)" for tag_type, number in sorted(omitted.items()))
            section.add_subsection(
                ResultSection(
                    "Tags omitted",
                    body=f"The Network IOCs sections of this result are limited to {MAX_IOC_TAGS} distinct tags, "
                    f"with values from requests and identified protocols kept first. "
                    f"Not tagged from this task: {counts}.",
                )
            )


def _config_rows(value: Any, field: str = "") -> list[dict[str, Any]]:
    """Flatten typed configuration values into readable field/value rows."""
    if isinstance(value, dict):
        return [row for k, v in value.items() for row in _config_rows(v, f"{field}.{k}" if field else k)]
    if isinstance(value, list):
        return [row for i, v in enumerate(value, 1) for row in _config_rows(v, f"{field} [{i}]")]
    if value is None or value == "":
        return []
    return [{"Field": field, "Value": value}]


def _config_section(cfg: dict[str, Any], resource: str | None, tasks: list[str] | None = None) -> ResultTableSection:
    family = (cfg.get("family") or "").strip().upper() or "UNKNOWN"
    section = ResultTableSection(title_text=family)
    for row in _config_rows(_filter_config(cfg)):
        section.add_row(TableRow(**row))
    if resource:
        section.add_row(TableRow(Field="Extraction resource", Value=resource))
    if tasks:
        section.add_row(TableRow(Field="Tasks", Value=", ".join(tasks)))
    iocs = ResultTableSection(title_text="Configuration IOCs", auto_collapse=True)
    extract_iocs_from_text_blob(blob=json.dumps(cfg), result_section=iocs)
    section.tags.update(iocs.tags)
    section.add_subsection(iocs)
    section.set_heuristic(100, signature=family)
    if family != "UNKNOWN":
        section.add_tag(tag_type="attribution.family", value=family)
    section.add_subsection(
        ResultSection(title_text="Raw Config", body_format="JSON", body=json.dumps(cfg), auto_collapse=True)
    )
    return section


def _add_execution_sections(parent: ResultSection, task: DynamicReport, label: str) -> None:
    """Summarize one task and add its correlated execution view."""
    counts = (
        len(task.ontology.get_processes()),
        len(task.ontology.get_network_connections()),
        len(view_signatures(task)),
    )
    if any(counts):
        parent.add_line(
            f"Observed: {counts[0]} process instance(s), {counts[1]} network connection(s), {counts[2]} signature(s)."
        )
    else:
        parent.add_line("No process, network or signature evidence in this task report.")
    view, notes = build_sandbox_view(task, f"Execution: {label}")
    reuse = reused_pid_lines(task)
    if notes or reuse:
        parent.add_subsection(ResultSection("Execution view limits", body="\n".join([*notes, *reuse])))
    if view is None:
        return
    # The helper tree is not shown; it supplies the searchable process tags.
    view.tags.update(task.ontology.get_process_tree_result_section().tags)
    parent.add_subsection(view)


def _mark_incomplete(section: ResultSection, task_id: str, diagnostics: Iterable[str]) -> None:
    """Flag a task section when any diagnostic, from whichever stage, concerns that task."""
    if any(d.startswith((f"Task {task_id}:", f"Task {task_id},")) for d in diagnostics):
        section.add_line("This task's evidence is incomplete; see Analysis completeness.")


def _add_context_lines(section: ResultSection, evidence: ExtractedEvidence, label: Callable[[str], str]) -> None:
    for name, values in (
        ("Path", evidence.paths),
        ("Extraction resource", evidence.resources),
        ("Tasks", [label(task_id) for task_id in evidence.tasks]),
    ):
        if values:
            section.add_line(f"{name}: {', '.join(values)}")


TRIAGE_POLL_DELAY = 10
try:
    MAX_ANALYSIS_TIMEOUT = int(os.environ["MAX_ANALYSIS_TIMEOUT"])
except KeyError:
    MAX_ANALYSIS_TIMEOUT = 600


def _filter_process_prims(prims: dict) -> dict:  # type: ignore[type-arg]
    return {k: v for k, v in prims.items() if k in _PROCESS_MODEL_FIELDS}


def _attach_dynamic_ontology(service: ServiceBase, ontres: OntologyResults) -> None:
    for process in ontres.get_processes():
        service.ontology.add_result_part(cast(Any, ProcessModel), _filter_process_prims(process.as_primitives()))
    for sandbox in ontres.get_sandboxes():
        service.ontology.add_result_part(cast(Any, SandboxModel), sandbox.as_primitives())
    for sig in ontres.get_signatures():
        service.ontology.add_result_part(cast(Any, SignatureModel), sig.as_primitives())
    for nc in ontres.get_network_connections():
        nc_prims = nc.as_primitives()
        if nc_prims.get("process"):
            nc_prims["process"] = _filter_process_prims(nc_prims["process"])
        service.ontology.add_result_part(cast(Any, NetworkConnectionModel), nc_prims)


def _is_submission_not_reported(submission: dict | None) -> bool:  # type: ignore[type-arg]
    if not submission:
        return True
    return submission.get("status") not in {"reported", "failed"}


def _retry_on_not_found(exception: Exception) -> bool:
    return isinstance(exception, ServerError) and exception.status == 404


def _format_url_search_query(uri: str) -> str:
    if any(char in {'"', "\\"} or char.isspace() or not char.isprintable() for char in uri):
        raise ValueError("URI cannot be represented safely in a Triage search query")
    return f'url:"{uri}"'


@retry(
    wait_fixed=TRIAGE_POLL_DELAY * 1000,
    stop_max_delay=MAX_ANALYSIS_TIMEOUT * 1000,
    stop_max_attempt_number=(MAX_ANALYSIS_TIMEOUT / TRIAGE_POLL_DELAY),
    retry_on_result=_is_submission_not_reported,
    retry_on_exception=_retry_on_not_found,
)
def wait_for_submission(service: Any, submission_id: str) -> dict:  # type: ignore[type-arg]
    submission = service.client.sample_by_id(submission_id)
    service.log.info(f"{submission['id']} status: {submission['status']}")
    return submission


class TriageSandbox(ServiceBase):
    def __init__(self, config: dict | None = None) -> None:
        super().__init__(config)
        # Same fallback as TriageClient, so links point at the Triage UI the API calls go to
        root_url: str = self.config.get("root_url") or DEFAULT_ROOT_URL
        self.web_url = root_url.replace("api.", "").replace("/api", "").rstrip("/")

    def search_triage(self, request: ServiceRequest) -> dict | None:  # type: ignore[type-arg]
        if request.task.fileinfo.uri_info and request.get_param("submit_as_url"):
            query = _format_url_search_query(request.task.fileinfo.uri_info.uri)
        else:
            query = f"sha256:{request.sha256}"
        submission = self.client.search_one(query=query)
        if submission:
            self.log.debug(f"Submission: {submission['id']}")
        else:
            self.log.debug(f"Existing sample not found: {request.sha256}")
        return submission

    def submit_triage(self, request: ServiceRequest) -> dict | None:  # type: ignore[type-arg]
        submission = None
        if request.task.fileinfo.uri_info and request.get_param("submit_as_url"):
            submission = self.client.submit_sample_url(url=request.task.fileinfo.uri_info.uri)
        elif request.file_type in SUPPORTED_FILE_TYPES:
            with open(request.file_path, "rb") as fh:
                submission = self.client.submit_sample_file(
                    filename=request.file_name,
                    file=fh,
                    network=request.get_param("network"),
                    timeout=request.get_param("analysis_timeout_in_seconds"),
                )
        return submission

    def _text_section(
        self, request: ServiceRequest, title: str, text: str, name: str
    ) -> tuple[ResultSection, str | None]:
        """Show recovered text up to MAX_INLINE_TEXT, keeping longer text as supplementary evidence.

        Returns the section and a diagnostic when the complete text could not be retained.
        """
        section = ResultSection(title, auto_collapse=True)
        diagnostic = None
        if len(text) > MAX_INLINE_TEXT:
            digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
            file_name = f"{name}_{digest}.txt"
            section.add_line(f"Showing the first {MAX_INLINE_TEXT} of {len(text)} characters.")
            try:
                if file_name not in self._supplementary_names:
                    path = os.path.join(self.working_directory, file_name)
                    with open(path, "w", encoding="utf-8", errors="replace") as fh:
                        fh.write(text)
                    request.add_supplementary(path, file_name, f"{title} recovered by Triage")
                    self._supplementary_names.add(file_name)
                section.add_line(f"Complete text: supplementary file {file_name}")
            except Exception as exc:
                self.log.error(exc)
                diagnostic = f"{title}: complete text could not be retained."
        section.add_line(text[:MAX_INLINE_TEXT])
        return section, diagnostic

    def _dropper_section(
        self, request: ServiceRequest, evidence: ExtractedEvidence, label: Callable[[str], str]
    ) -> tuple[ResultSection, list[str]]:
        details = evidence.details
        section = ResultSection(f"Dropper ({details['language']})" if details["language"] else "Dropper")
        _add_context_lines(section, evidence, label)
        if details["urls"]:
            urls = _bounded_table("Dropper URLs", details["urls"], "URL")
            urls.auto_collapse = False
            # Payload URLs are recovered from script text, not contacted by the sandbox.
            for row in details["urls"]:
                try:
                    add_tag(urls, "network.static.uri", row["URL"])
                except ValueError:
                    # A URL urlsplit rejects stays visible in its row without a tag.
                    continue
            section.add_subsection(urls)
        diagnostics = []
        for title, field, name in (
            ("Dropper source", "source", "dropper_source"),
            ("Deobfuscated dropper", "deobfuscated", "dropper_deobfuscated"),
        ):
            if details[field]:
                text_section, diagnostic = self._text_section(request, title, details[field], name)
                section.add_subsection(text_section)
                if diagnostic:
                    diagnostics.append(diagnostic)
        return section, diagnostics

    def _ransom_section(
        self, request: ServiceRequest, evidence: ExtractedEvidence, label: Callable[[str], str]
    ) -> tuple[ResultSection, list[str]]:
        details = evidence.details
        family = (details["family"] or "").upper()
        section = ResultSection(f"Ransom note ({family})" if family else "Ransom note")
        if family:
            section.add_tag(tag_type="attribution.family", value=family)
        if details["target"]:
            section.add_line(f"Target: {details['target']}")
        _add_context_lines(section, evidence, label)
        if details["rows"]:
            contacts = _bounded_table("Contact and payment details", details["rows"], "contact detail")
            contacts.auto_collapse = False
            for email in details["emails"]:
                add_tag(contacts, "network.email.address", email)
            for url in details["urls"]:
                add_tag(contacts, "network.static.uri", url)
            section.add_subsection(contacts)
        if not details["note"]:
            return section, []
        note, diagnostic = self._text_section(request, "Ransom note text", details["note"], "ransom_note")
        note.auto_collapse = False
        section.add_subsection(note)
        return section, [diagnostic] if diagnostic else []

    def _credentials_section(
        self, request: ServiceRequest, evidence: ExtractedEvidence, label: Callable[[str], str]
    ) -> tuple[ResultSection, list[str]]:
        section = ResultSection(f"Credentials ({evidence.details['protocol']})")
        _add_context_lines(section, evidence, label)
        credentials = _bounded_table("Recovered credentials", evidence.details["rows"], "credential")
        credentials.auto_collapse = False
        section.add_subsection(credentials)
        return section, []

    def _add_evidence_sections(
        self,
        request: ServiceRequest,
        parent: ResultSection,
        evidence: Iterable[ExtractedEvidence],
        triage_result: TriageResult,
        task_id: str | None = None,
    ) -> None:
        """Render non-configuration records. These sections carry no heuristic: scoring is unchanged."""
        renderers = {
            "credentials": self._credentials_section,
            "dropper": self._dropper_section,
            "ransom_note": self._ransom_section,
        }
        for record in evidence:
            section, diagnostics = renderers[record.kind](request, record, triage_result.task_label)
            parent.add_subsection(section)
            # Naming the task is what lets its section be marked incomplete.
            triage_result.diagnostics.extend(f"Task {task_id}: {d}" if task_id else d for d in diagnostics)

    def start(self) -> None:
        self.log.info(f"start() from {self.service_attributes.name} service called")

    def execute(self, request: ServiceRequest) -> None:
        self.client = TriageClient(
            token=request.get_param("api_key") or self.config.get("api_key"), root_url=self.config.get("root_url")
        )
        self.allow_dynamic_submit = request.get_param("allow_dynamic_submit") and self.config.get(
            "allow_dynamic_submit"
        )
        try:
            submission = None
            if request.get_param("use_existing_submission"):
                self.log.debug("Searching for file...")
                submission = self.search_triage(request)
            if self.allow_dynamic_submit and not submission:
                self.log.debug("Submitting file...")
                submission = self.submit_triage(request)
            if not submission:
                self.log.info("File not found or submitted. Returning nothing.")
                return None
        except ServerError as e:
            self.log.error(f"Triage Server Error: {e.status} - {e.kind} - {e.message}")
            raise
        except Exception as e:
            self.log.error(e)
            raise

        self._supplementary_names: set[str] = set()
        try:
            wait_for_submission(service=self, submission_id=submission["id"])
            triage_result = TriageResult(self.client, self.client.sample_by_id(sample_id=submission["id"]))
            for mc in triage_result.malware_config:
                self.ontology.add_result_part(cast(Any, MalwareConfig), mc.as_primitives(strip_null=True))
            result = Result()
            sandbox_section = ResultSection("Sandbox Information")
            sandbox_section.add_subsection(_link_section(f"{self.web_url}/{triage_result.sample.id}"))
            sandbox_section.add_line(f"Submitted: {triage_result.sample.submitted}")
            sandbox_section.add_line(f"Completed: {triage_result.sample.completed}")
            if triage_result.task_rows:
                sandbox_section.add_subsection(_bounded_table("Analysis tasks", triage_result.task_rows, "task"))
            # Single Overview section: signatures, malware config and other extracted evidence
            if triage_result.overview_signatures or triage_result.overview_configs or triage_result.overview_evidence:
                overview_section = ResultSection(title_text="Overview", auto_collapse=True)
                if triage_result.overview_signatures:
                    overview_sigs = ResultSection(title_text="Signatures", auto_collapse=True)
                    for sig in triage_result.overview_signatures:
                        # Only trust yara_rule for genuine static YARA matches (sample or memory dump).
                        # A behavioral signature can carry a yara_rule on a *file* indicator too, and
                        # that must not override the behavior's own name.
                        yara_rule = next(
                            (
                                i["yara_rule"]
                                for i in sig.get("indicators", [])
                                if i.get("yara_rule") and _is_static_yara_resource(i.get("resource"))
                            ),
                            None,
                        )
                        raw_name = sig.get("label") or yara_rule or sig.get("name", "")
                        name = raw_name.upper()
                        s = ResultSection(title_text=name)
                        s.add_tag(tag_type="dynamic.signature.name", value=name)
                        families = [t.split(":")[-1].upper() for t in sig.get("tags", []) if t.startswith("family:")]
                        for f in families:
                            s.add_tag(tag_type="attribution.family", value=f)
                        for rk in dict.fromkeys(
                            k for i in sig.get("indicators", []) if (k := _normalize_registry_key(i.get("ioc") or ""))
                        ):
                            s.add_tag(tag_type="dynamic.registry_key", value=rk)
                        score = (sig.get("score") or 0) * 100
                        if score >= 1000:
                            s.set_heuristic(5, signature=name)
                        elif score >= 800:
                            s.set_heuristic(4, signature=name)
                        elif score >= 500:
                            s.set_heuristic(3, signature=name)
                        elif score >= 100:
                            s.set_heuristic(2, signature=name)
                        else:
                            s.set_heuristic(1, signature=name)
                        for ttp_id in sig.get("ttp", []):
                            if attack_id := resolve_attack_id(ttp_id):
                                s.heuristic.add_attack_id(attack_id)
                        indicator_texts = list(
                            dict.fromkeys(t for i in sig.get("indicators", []) if (t := _indicator_text(i)))
                        )
                        description = (
                            sig.get("desc")
                            or (sig.get("name") if raw_name == yara_rule else None)
                            or ("\n".join(indicator_texts) if indicator_texts else None)
                        )
                        if description:
                            s.add_line(description)
                            if description.count("\n") + 1 > 3:
                                s.auto_collapse = True
                        observed = triage_result.signature_targets.get(sig.get("label") or sig.get("name", ""))
                        if observed:
                            s.add_line(f"Observed in: {'; '.join(observed)}")
                        # Overview indicators carry no task, so process references stay raw.
                        rows = {
                            tuple(row.values()): row
                            for i in sig.get("indicators", [])
                            if any(
                                (
                                    row := _indicator_row(
                                        i,
                                        _process_ref(i.get("procid"), i.get("pid")),
                                        _process_ref(i.get("procid_target"), i.get("pid_target")),
                                    )
                                ).values()
                            )
                        }
                        if rows:
                            s.add_subsection(_bounded_table("Indicators", list(rows.values()), "indicator"))
                        overview_sigs.add_subsection(s)
                    overview_section.add_subsection(overview_sigs)
                if triage_result.overview_configs:
                    overview_mc = ResultSection(title_text="Malware Config", auto_collapse=True)
                    for cfg, resource, tasks in zip(
                        triage_result.overview_configs,
                        triage_result.overview_config_resources,
                        triage_result.overview_config_tasks,
                    ):
                        labels = [triage_result.task_label(task_id) for task_id in tasks]
                        overview_mc.add_subsection(_config_section(cfg, resource, labels))
                    overview_section.add_subsection(overview_mc)
                self._add_evidence_sections(
                    request, overview_section, triage_result.overview_evidence.values(), triage_result
                )
                sandbox_section.add_subsection(overview_section)

            rows_by_task = {row["Task"]: row for row in triage_result.task_rows}
            task_sections: dict[str, ResultSection] = {}
            ioc_sections: list[ResultTableSection] = []
            backed_iocs: set[tuple[str, str]] = set()
            for task in triage_result.sample.task_reports:
                _attach_dynamic_ontology(self, task.ontology)
                task_section = ResultSection(f"Task: {triage_result.task_label(task.task_id)}")
                task_section.add_subsection(_link_section(f"{self.web_url}/{task.session}"))
                # Target and selection fall back to the sample and overview task lists;
                # the platform line describes the same values as the exported Sandbox.
                row = rows_by_task.get(task.task_id, {})
                for name, value in (
                    ("Target", row.get("Target")),
                    ("Selection", row.get("Selection")),
                    ("Platform", task.platform_text),
                    ("Resource", task.resource),
                ):
                    if value:
                        task_section.add_line(f"{name}: {value}")
                source = f"task {triage_result.sample.id}-{task.task_id}" + (
                    f" ({row['Target']})" if row.get("Target") else ""
                )
                _add_execution_sections(task_section, task, triage_result.task_label(task.task_id))
                sigs_section = ResultSection(title_text="Signatures", auto_collapse=True)
                sig_subsections: dict[str, ResultSection] = {}
                for sig in task.ontology.get_signatures():
                    sig = cast(Any, sig)
                    name = sig.name.upper()
                    if name in sig_subsections:
                        for attr in sig.attributes:
                            if attr.source.ontology_id.startswith("process_"):
                                sig_subsections[name].add_tag(tag_type="dynamic.processtree_id", value=attr.source.tag)
                        for attack in sig.attacks:
                            sig_subsections[name].heuristic.add_attack_id(attack["attack_id"])
                    else:
                        s = ResultSection(title_text=name)
                        s.add_tag(tag_type="dynamic.signature.name", value=name)
                        for f in sig.malware_families:
                            s.add_tag(tag_type="attribution.family", value=f)
                        for rk in task.signature_registry_keys.get(sig.name, []):
                            s.add_tag(tag_type="dynamic.registry_key", value=rk)
                        score = sig.score
                        if score >= 1000:
                            s.set_heuristic(5, signature=name)
                        elif score >= 800:
                            s.set_heuristic(4, signature=name)
                        elif score >= 500:
                            s.set_heuristic(3, signature=name)
                        elif score >= 100:
                            s.set_heuristic(2, signature=name)
                        else:
                            s.set_heuristic(1, signature=name)
                        for attack in sig.attacks:
                            s.heuristic.add_attack_id(attack["attack_id"])
                        for attr in sig.attributes:
                            if attr.source.ontology_id.startswith("process_"):
                                s.add_tag(tag_type="dynamic.processtree_id", value=attr.source.tag)
                        # Surface the human-readable description when present
                        desc = task.signature_descriptions.get(sig.name)
                        if desc:
                            s.add_line(desc)
                            if desc.count("\n") + 1 > 3:
                                s.auto_collapse = True
                        indicators = task.signature_indicators.get(sig.name)
                        if indicators:
                            s.add_subsection(_bounded_table("Indicators", indicators, "indicator"))
                        # program_crash: list the process(es) that actually crashed
                        # (not the crash-reporting process, e.g. WerFault.exe)
                        crashed = task.crashed_processes.get(sig.name)
                        if crashed:
                            crash_tree = ResultProcessTreeSection(title_text="Crashed Process(es)")
                            crash_tree.auto_collapse = True
                            # Instances that reused a PID are distinct crashes.
                            seen_instances: set = set()
                            for p in crashed:
                                p = cast(Any, p)
                                if p.objectid.guid in seen_instances:
                                    continue
                                seen_instances.add(p.objectid.guid)
                                crash_tree.add_process(ProcessItem(pid=p.pid, name=p.image, cmd=p.command_line))
                            s.add_subsection(crash_tree)
                        sig_subsections[name] = s
                for sig_section in reversed(sorted(sig_subsections.values(), key=lambda s: s.heuristic.heur_id)):
                    sigs_section.add_subsection(sig_section)
                if task.process_rows:
                    task_section.add_subsection(
                        _bounded_table("Process instances", task.process_rows, "process instance")
                    )
                task_section.add_subsection(sigs_section)
                ioc_section, backed = _network_ioc_section(task)
                ioc_sections.append(ioc_section)
                backed_iocs |= backed
                task_section.add_subsection(ioc_section)
                if task.extracted:
                    malware_section = ResultSection(title_text="Malware Config", auto_collapse=True)
                    for cfg, resource in zip(task.configs, task.config_resources):
                        malware_section.add_subsection(_config_section(cfg, resource))
                    if malware_section.subsections:
                        task_section.add_subsection(malware_section)
                self._add_evidence_sections(request, task_section, task.evidence.values(), triage_result, task.task_id)
                for protocol, evidence in (("DNS", task.dns_evidence), ("HTTP", task.http_evidence)):
                    if evidence:
                        task_section.add_subsection(
                            ResultSection(
                                f"{protocol} evidence",
                                body_format="JSON",
                                body=json.dumps(evidence),
                                auto_collapse=True,
                            )
                        )
                sandbox_section.add_subsection(task_section)
                task_sections[task.task_id] = task_section
                if request.get_param("extract_pcap"):
                    try:
                        temp_path = self.client.download_task_file(
                            sample_id=triage_result.sample.id,
                            task_id=task.task_id,
                            name="dump.pcapng",
                            directory=self.working_directory,
                        )
                        request.add_extracted(
                            path=temp_path,
                            name=f"{triage_result.sample.id}-{task.task_id}-dump.pcapng",
                            description=f"PCAP file from {source}",
                        )
                    except Exception as e:
                        self.log.error(e)
                        triage_result.diagnostics.append(f"Task {task.task_id}: PCAP artifact extraction failed.")
                if task.dumped and (request.get_param("extract_memdump") or request.get_param("extract_dropped_files")):
                    for dump in task.dumped:
                        if dump["kind"] == "region" and request.get_param("extract_memdump"):
                            self.log.debug(f"Downloading {dump['name']}")
                            try:
                                temp_path = self.client.download_task_file(
                                    sample_id=triage_result.sample.id,
                                    task_id=task.task_id,
                                    name=dump["name"],
                                    directory=self.working_directory,
                                )
                                request.add_extracted(
                                    path=temp_path,
                                    name=dump["name"],
                                    description=f"Memdump file from {source}",
                                )
                            except Exception as e:
                                self.log.error(e)
                                triage_result.diagnostics.append(
                                    f"Task {task.task_id}: artifact extraction failed: {dump['name']}"
                                )
                        if dump["kind"] == "martian" and request.get_param("extract_dropped_files"):
                            self.log.debug(f"Downloading {dump['name']}")
                            try:
                                temp_path = self.client.download_task_file(
                                    sample_id=triage_result.sample.id,
                                    task_id=task.task_id,
                                    name=dump["name"],
                                    directory=self.working_directory,
                                )
                                request.add_extracted(
                                    path=temp_path,
                                    name=dump["name"],
                                    description=f"Dropped file from {source}",
                                )
                            except Exception as e:
                                self.log.error(e)
                                triage_result.diagnostics.append(
                                    f"Task {task.task_id}: artifact extraction failed: {dump['name']}"
                                )
            _limit_ioc_tags(ioc_sections, backed_iocs)
            # Marked last: artifact downloads add diagnostics after a task section is built.
            for task_id, section in task_sections.items():
                _mark_incomplete(section, task_id, triage_result.diagnostics)
            if triage_result.diagnostics:
                completeness = ResultSection("Analysis completeness")
                completeness.add_line("Some analysis evidence is unavailable; absence of detections is inconclusive.")
                for diagnostic in dict.fromkeys(triage_result.diagnostics):
                    completeness.add_line(diagnostic)
                sandbox_section.add_subsection(completeness)
            result.add_section(sandbox_section)
            request.result = result
        except RetryError:
            self.log.error("Max retries exceeded for sample.")
            raise
