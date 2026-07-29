"""Command-line investigation interface for stored events and alerts."""

import argparse
import sys
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path

from ai_summary import (
    AIConfig,
    AIConfigurationError,
    AIProviderError,
    LOCAL_MODEL,
    LOCAL_PROVIDER,
    SummaryProvider,
    create_summary_provider,
    generate_alert_summary,
    generate_local_summary,
    load_ai_config,
)
from database import (
    AlertEnrichment,
    AlertSummary,
    DEFAULT_DATABASE_PATH,
    StoredAlert,
    StoredAuthEvent,
    create_alert_enrichments_table,
    create_alert_summaries_table,
    create_alerts_table,
    create_auth_events_table,
    create_knowledge_tables,
    create_log_import_tables,
    get_alert_by_id,
    get_alert_summary,
    get_alerts,
    get_alerts_by_severity,
    get_alerts_by_type,
    get_alerts_without_summaries,
    get_events,
    get_events_by_ip,
    get_events_by_type,
    get_events_by_username,
    get_log_imports,
    insert_alert_summary,
    insert_alerts,
    open_database,
)
from detector import run_all_detections
from enrichment import KnowledgeUnavailableError, generate_alert_enrichment
from knowledge_ingest import ingest_knowledge_directory
from log_importer import LogImportError, get_import_result, import_log_file
from retriever import search_knowledge
from time_utils import DEFAULT_LOG_YEAR


EVENT_TYPE_ALIASES = {
    "failed_login": "failed_password",
    "successful_login": "accepted_password",
}
ALERT_TYPE_ALIASES = {
    "brute_force": "ssh_brute_force",
}


def _knowledge_limit(value: str) -> int:
    """Validate the small result limit accepted by knowledge search."""
    try:
        limit = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("limit must be an integer") from error
    if not 1 <= limit <= 20:
        raise argparse.ArgumentTypeError("limit must be between 1 and 20")
    return limit


def _log_year(value: str) -> int:
    try:
        year = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("year must be an integer") from error
    if not 1 <= year <= 9999:
        raise argparse.ArgumentTypeError("year must be between 1 and 9999")
    return year


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser and its investigation subcommands."""
    parser = argparse.ArgumentParser(
        description="Search SSH authentication events and security alerts."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    events_parser = subparsers.add_parser(
        "events", help="Show or filter authentication events."
    )
    event_filters = events_parser.add_mutually_exclusive_group()
    event_filters.add_argument("--ip", help="Filter by exact source IP address.")
    event_filters.add_argument("--user", help="Filter by exact username.")
    event_filters.add_argument(
        "--type",
        dest="event_type",
        help="Filter by event type, such as failed_login.",
    )

    alerts_parser = subparsers.add_parser(
        "alerts", help="Show or filter security alerts."
    )
    alert_filters = alerts_parser.add_mutually_exclusive_group()
    alert_filters.add_argument(
        "--severity", help="Filter by severity, case-insensitively."
    )
    alert_filters.add_argument(
        "--type",
        dest="alert_type",
        help="Filter by alert type, such as brute_force.",
    )
    alert_filters.add_argument(
        "--id",
        dest="alert_id",
        type=int,
        help="Show detailed information for one alert ID.",
    )

    subparsers.add_parser("detect", help="Run all detection rules again.")

    summarize_parser = subparsers.add_parser(
        "summarize", help="Explain existing alerts with AI or the local fallback."
    )
    summary_targets = summarize_parser.add_mutually_exclusive_group(required=True)
    summary_targets.add_argument(
        "--alert-id", type=int, help="Generate or display one alert summary."
    )
    summary_targets.add_argument(
        "--all",
        dest="all_alerts",
        action="store_true",
        help="Summarize alerts missing a summary for the selected provider and model.",
    )
    summarize_parser.add_argument(
        "--local",
        action="store_true",
        help="Use the deterministic rule-based summary without an API key.",
    )

    knowledge_parser = subparsers.add_parser(
        "knowledge", help="Ingest or search the local security knowledge base."
    )
    knowledge_commands = knowledge_parser.add_subparsers(
        dest="knowledge_command", required=True
    )
    knowledge_commands.add_parser(
        "ingest", help="Import bundled JSON, Markdown, and text sources."
    )
    knowledge_search = knowledge_commands.add_parser(
        "search", help="Search locally indexed source excerpts."
    )
    knowledge_search.add_argument("--query", required=True, help="Search terms.")
    knowledge_search.add_argument(
        "--limit", type=_knowledge_limit, default=5, help="Results to show (1-20)."
    )

    enrich_parser = subparsers.add_parser(
        "enrich", help="Ground one existing alert with retrieved local sources."
    )
    enrich_parser.add_argument("--alert-id", type=int, required=True)
    enrichment_method = enrich_parser.add_mutually_exclusive_group(required=True)
    enrichment_method.add_argument(
        "--local", action="store_true", help="Use deterministic local enrichment."
    )
    enrichment_method.add_argument(
        "--ai",
        dest="use_ai",
        action="store_true",
        help="Ask the configured AI to explain only the retrieved evidence.",
    )

    import_parser = subparsers.add_parser(
        "import-log", help="Safely import one local SSH authentication log."
    )
    import_parser.add_argument("path", type=Path)
    import_parser.add_argument(
        "--no-detect",
        dest="run_detections",
        action="store_false",
        help="Import events without running detections afterward.",
    )
    import_parser.add_argument(
        "--year",
        type=_log_year,
        default=DEFAULT_LOG_YEAR,
        help="Year absent from syslog lines.",
    )

    imports_parser = subparsers.add_parser(
        "imports", help="Show recent log-import history."
    )
    imports_parser.add_argument("--limit", type=_knowledge_limit, default=20)
    imports_parser.add_argument(
        "--status", choices=("processing", "completed", "failed")
    )

    import_detail_parser = subparsers.add_parser(
        "import-details", help="Show one import and its rejected lines."
    )
    import_detail_parser.add_argument("--import-id", type=int, required=True)
    return parser


def _format_value(value: object | None) -> str:
    """Convert a table value into readable text."""
    return "-" if value is None or value == "" else str(value)


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Return a plain-text table with columns sized to their contents."""
    formatted_rows = [[_format_value(value) for value in row] for row in rows]
    widths = [
        max(len(header), *(len(row[index]) for row in formatted_rows))
        for index, header in enumerate(headers)
    ]

    def format_row(row: Sequence[str]) -> str:
        return " | ".join(
            value.ljust(widths[index]) for index, value in enumerate(row)
        )

    separator = "-+-".join("-" * width for width in widths)
    return "\n".join([format_row(headers), separator, *map(format_row, formatted_rows)])


def _print_events(events: list[StoredAuthEvent]) -> None:
    """Display authentication events as an investigation table."""
    if not events:
        print("No events found.")
        return

    rows = [
        (
            event["event_timestamp"] or event["timestamp"],
            event["username"],
            event["ip_address"],
            event["event_type"],
        )
        for event in events
    ]
    print(format_table(("Timestamp", "Username", "Source IP", "Event Type"), rows))


def _print_alerts(alerts: list[StoredAlert]) -> None:
    """Display security alerts as an investigation table."""
    if not alerts:
        print("No alerts found.")
        return

    rows = [
        (
            alert["id"],
            alert["alert_type"],
            alert["severity"].title(),
            alert["source_ip"],
            alert["event_count"],
            alert["window_start"],
            alert["window_end"],
        )
        for alert in alerts
    ]
    print(
        format_table(
            (
                "Alert ID",
                "Alert Type",
                "Severity",
                "Source IP",
                "Event Count",
                "Window Start",
                "Window End",
            ),
            rows,
        )
    )


def _print_alert_detail(
    alert: StoredAlert, summary: AlertSummary | None
) -> None:
    """Display one complete alert and its latest stored summary."""
    print(f"Alert ID:       {alert['id']}")
    print(f"Alert type:     {alert['alert_type']}")
    print(f"Title:          {alert['title']}")
    print(f"Severity:       {alert['severity'].title()}")
    print(f"Source IP:      {alert['source_ip']}")
    print(f"Username:       {alert.get('username') or '-'}")
    print(f"Related events: {alert['event_count']}")
    print(f"Window start:   {alert.get('window_start') or '-'}")
    print(f"Window end:     {alert.get('window_end') or '-'}")
    print(f"Description:    {alert['description']}")
    print(f"Recommendation: {alert['recommendation']}")
    if summary is None:
        print("Stored summary: No stored summary.")
    else:
        print(
            f"Stored summary ({summary['provider']}/{summary['model']}):\n"
            f"{summary['summary']}"
        )


def _show_events(
    arguments: argparse.Namespace, database_path: str | Path
) -> None:
    """Query and display events selected by parsed CLI arguments."""
    with closing(open_database(database_path)) as connection:
        create_auth_events_table(connection)
        if arguments.ip:
            events = get_events_by_ip(connection, arguments.ip)
        elif arguments.user:
            events = get_events_by_username(connection, arguments.user)
        elif arguments.event_type:
            event_type = EVENT_TYPE_ALIASES.get(
                arguments.event_type, arguments.event_type
            )
            events = get_events_by_type(connection, event_type)
        else:
            events = get_events(connection)
    _print_events(events)


def _show_alerts(
    arguments: argparse.Namespace, database_path: str | Path
) -> bool:
    """Query and display alerts selected by parsed CLI arguments."""
    with closing(open_database(database_path)) as connection:
        create_alerts_table(connection)
        create_alert_summaries_table(connection)
        if arguments.alert_id is not None:
            alert = get_alert_by_id(connection, arguments.alert_id)
            if alert is None:
                print(f"Alert ID {arguments.alert_id} was not found.", file=sys.stderr)
                return False
            summary = get_alert_summary(connection, arguments.alert_id)
        elif arguments.severity:
            alerts = get_alerts_by_severity(connection, arguments.severity)
        elif arguments.alert_type:
            alert_type = ALERT_TYPE_ALIASES.get(
                arguments.alert_type, arguments.alert_type
            )
            alerts = get_alerts_by_type(connection, alert_type)
        else:
            alerts = get_alerts(connection)

    if arguments.alert_id is not None:
        _print_alert_detail(alert, summary)
        return True
    _print_alerts(alerts)
    return True


def _run_detections(database_path: str | Path) -> None:
    """Run all rules, persist new alerts, and report the result."""
    with closing(open_database(database_path)) as connection:
        create_auth_events_table(connection)
        create_alerts_table(connection)
        alerts_by_type = run_all_detections(connection)
        detected_alerts = [
            alert for alerts in alerts_by_type.values() for alert in alerts
        ]
        inserted_count = insert_alerts(connection, detected_alerts)

    print(f"Detections complete: {len(detected_alerts)} alert(s) detected.")
    print(f"New alerts stored: {inserted_count}.")


def _summary_settings(
    use_local: bool,
) -> tuple[str, str, AIConfig | None, SummaryProvider | None]:
    """Resolve local or configured provider settings without exposing secrets."""
    if use_local:
        return LOCAL_PROVIDER, LOCAL_MODEL, None, None
    config = load_ai_config()
    return config.provider, config.model, config, create_summary_provider(config)


def _create_summary_text(
    alert: StoredAlert,
    use_local: bool,
    config: AIConfig | None,
    provider: SummaryProvider | None,
) -> str:
    """Generate one local or provider-backed summary."""
    if use_local:
        return generate_local_summary(alert)
    assert config is not None
    assert provider is not None
    return generate_alert_summary(alert, config=config, provider=provider)


def _print_stored_summary(summary: AlertSummary, existing: bool = False) -> None:
    """Display one stored summary with its immutable identity."""
    status = "Existing" if existing else "Generated"
    print(
        f"{status} summary for alert {summary['alert_id']} "
        f"({summary['provider']}/{summary['model']}):"
    )
    print(summary["summary"])


def _summarize(arguments: argparse.Namespace, database_path: str | Path) -> bool:
    """Generate summaries for one alert or every currently unsummarized alert."""
    provider_name, model_name, config, provider = _summary_settings(arguments.local)

    with closing(open_database(database_path)) as connection:
        create_alerts_table(connection)
        create_alert_summaries_table(connection)

        if arguments.alert_id is not None:
            alert = get_alert_by_id(connection, arguments.alert_id)
            if alert is None:
                print(f"Alert ID {arguments.alert_id} was not found.", file=sys.stderr)
                return False

            existing = get_alert_summary(
                connection, alert["id"], provider_name, model_name
            )
            if existing is not None:
                _print_stored_summary(existing, existing=True)
                return True

            summary_text = _create_summary_text(
                alert, arguments.local, config, provider
            )
            insert_alert_summary(
                connection,
                alert["id"],
                provider_name,
                model_name,
                summary_text,
            )
            stored = get_alert_summary(
                connection, alert["id"], provider_name, model_name
            )
            assert stored is not None
            _print_stored_summary(stored)
            return True

        alerts = get_alerts_without_summaries(
            connection, provider_name, model_name
        )
        if not alerts:
            print(
                f"No alerts need a summary for {provider_name}/{model_name}."
            )
            return True

        for alert in alerts:
            summary_text = _create_summary_text(
                alert, arguments.local, config, provider
            )
            insert_alert_summary(
                connection,
                alert["id"],
                provider_name,
                model_name,
                summary_text,
            )
            stored = get_alert_summary(
                connection, alert["id"], provider_name, model_name
            )
            assert stored is not None
            _print_stored_summary(stored)
            print()
        print(f"Summaries generated: {len(alerts)}.")
        return True


def _run_knowledge(arguments: argparse.Namespace, database_path: str | Path) -> None:
    """Ingest or search the local knowledge base."""
    with closing(open_database(database_path)) as connection:
        create_knowledge_tables(connection)
        if arguments.knowledge_command == "ingest":
            stats = ingest_knowledge_directory(connection)
            print(
                "Knowledge ingestion complete: "
                f"{stats['inserted']} inserted, {stats['updated']} updated, "
                f"{stats['skipped']} unchanged; {stats['chunks']} chunks written."
            )
            return
        results = search_knowledge(connection, arguments.query, arguments.limit)
    if not results:
        print("No local knowledge matched that query.")
        return
    rows = [
        (
            result["external_id"],
            result["title"],
            result["organization"],
            f"{result['retrieval_score']:.6f}",
            result["content"],
        )
        for result in results
    ]
    print(
        format_table(
            ["Source ID", "Title", "Organization", "Score", "Excerpt"],
            rows,
        )
    )


def _print_enrichment(enrichment: AlertEnrichment, existing: bool) -> None:
    """Display structured enrichment sections and transparent source evidence."""
    state = "Existing" if existing else "Created"
    print(
        f"{state} {enrichment['method']} enrichment for alert "
        f"{enrichment['alert_id']} "
        f"({enrichment['provider']}/{enrichment['model']})"
    )
    print(f"\nObserved facts\n{enrichment['observed_facts']}")
    print(f"\nExplanation\n{enrichment['explanation']}")
    print("\nRelated MITRE ATT&CK techniques")
    if enrichment["mitre_techniques"]:
        for technique in enrichment["mitre_techniques"]:
            print(
                f"- {technique['technique_id']} {technique['name']}: "
                f"{technique['rationale']}"
            )
    else:
        print("- No predefined related technique.")
    print("\nInvestigation steps")
    for step in enrichment["investigation_steps"]:
        print(f"- {step}")
    print("\nResponse guidance")
    for step in enrichment["response_steps"]:
        print(f"- {step}")
    print("\nRetrieved sources")
    for index, citation in enumerate(enrichment["citations"], start=1):
        print(
            f"[S{index}] {citation['title']} — {citation['organization']} "
            f"({citation['external_id']}, score {citation['retrieval_score']:.6f})"
        )
        print(f"  {citation['source_url'] or 'Local source (no URL)'}")
        print(f"  {citation['content']}")


def _enrich(arguments: argparse.Namespace, database_path: str | Path) -> bool:
    """Generate a local or AI-assisted enrichment for one stored alert."""
    if arguments.alert_id <= 0:
        print("Alert ID must be a positive integer.", file=sys.stderr)
        return False
    with closing(open_database(database_path)) as connection:
        create_alerts_table(connection)
        create_knowledge_tables(connection)
        create_alert_enrichments_table(connection)
        alert = get_alert_by_id(connection, arguments.alert_id)
        if alert is None:
            print(f"Alert ID {arguments.alert_id} was not found.", file=sys.stderr)
            return False
        enrichment, created = generate_alert_enrichment(
            connection, alert, use_ai=arguments.use_ai
        )
    _print_enrichment(enrichment, existing=not created)
    return True


def _print_import_result(result: dict[str, object]) -> None:
    """Display the stable import counts shared by CLI and API."""
    print(f"Import ID:        {result['id']}")
    print(f"Filename:         {result['original_filename']}")
    print(f"Status:           {result['status']}")
    print(f"Total lines:      {result['total_lines']}")
    print(f"Parsed lines:     {result['parsed_lines']}")
    print(f"Rejected lines:   {result['rejected_lines']}")
    print(f"New events:       {result['inserted_events']}")
    print(f"Duplicate events: {result['duplicate_events']}")
    print(f"Detections run:   {'yes' if result['detections_run'] else 'no'}")
    print(f"Alerts detected:  {result['alerts_detected']}")
    print(f"New alerts:       {result['alerts_inserted']}")
    if result.get("error_message"):
        print(f"Error:            {result['error_message']}")


def _import_log(arguments: argparse.Namespace, database_path: str | Path) -> bool:
    with closing(open_database(database_path)) as connection:
        result = import_log_file(
            connection,
            arguments.path,
            run_detections=arguments.run_detections,
            default_year=arguments.year,
        )
    _print_import_result(result)
    return True


def _show_imports(arguments: argparse.Namespace, database_path: str | Path) -> None:
    with closing(open_database(database_path)) as connection:
        create_log_import_tables(connection)
        imports = get_log_imports(
            connection, limit=arguments.limit, status=arguments.status
        )
    if not imports:
        print("No log imports found.")
        return
    rows = [
        (
            item["id"],
            item["imported_at"],
            item["original_filename"],
            item["status"],
            item["total_lines"],
            item["inserted_events"],
            item["duplicate_events"],
            item["rejected_lines"],
        )
        for item in imports
    ]
    print(
        format_table(
            [
                "ID",
                "Imported",
                "Filename",
                "Status",
                "Lines",
                "New Events",
                "Duplicates",
                "Rejected",
            ],
            rows,
        )
    )


def _show_import_detail(
    arguments: argparse.Namespace, database_path: str | Path
) -> bool:
    if arguments.import_id <= 0:
        print("Import ID must be a positive integer.", file=sys.stderr)
        return False
    with closing(open_database(database_path)) as connection:
        create_log_import_tables(connection)
        result = get_import_result(connection, arguments.import_id)
    if result is None:
        print(f"Import ID {arguments.import_id} was not found.", file=sys.stderr)
        return False
    _print_import_result(result)
    print(f"File hash:        {result['file_hash']}")
    errors = result.get("errors", [])
    if errors:
        print("\nRejected lines")
        for error in errors:
            print(
                f"- Line {error['line_number']}: {error['reason']}\n"
                f"  {error['raw_line']}"
            )
    else:
        print("\nNo rejected lines.")
    return True


def main(
    argv: Sequence[str] | None = None,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
) -> int:
    """Run the requested investigation command and return its exit status."""
    arguments = build_parser().parse_args(argv)

    try:
        if arguments.command == "events":
            _show_events(arguments, database_path)
        elif arguments.command == "alerts":
            return 0 if _show_alerts(arguments, database_path) else 1
        elif arguments.command == "detect":
            _run_detections(database_path)
        elif arguments.command == "summarize":
            return 0 if _summarize(arguments, database_path) else 1
        elif arguments.command == "knowledge":
            _run_knowledge(arguments, database_path)
        elif arguments.command == "enrich":
            return 0 if _enrich(arguments, database_path) else 1
        elif arguments.command == "import-log":
            return 0 if _import_log(arguments, database_path) else 1
        elif arguments.command == "imports":
            _show_imports(arguments, database_path)
        else:
            return 0 if _show_import_detail(arguments, database_path) else 1
        return 0
    except (
        AIConfigurationError,
        AIProviderError,
        KnowledgeUnavailableError,
        LogImportError,
        ValueError,
    ) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
