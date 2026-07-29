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
    AlertSummary,
    DEFAULT_DATABASE_PATH,
    StoredAlert,
    StoredAuthEvent,
    create_alert_summaries_table,
    create_alerts_table,
    create_auth_events_table,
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
    insert_alert_summary,
    insert_alerts,
    open_database,
)
from detector import run_all_detections


EVENT_TYPE_ALIASES = {
    "failed_login": "failed_password",
    "successful_login": "accepted_password",
}
ALERT_TYPE_ALIASES = {
    "brute_force": "ssh_brute_force",
}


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
        else:
            return 0 if _summarize(arguments, database_path) else 1
        return 0
    except (AIConfigurationError, AIProviderError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
