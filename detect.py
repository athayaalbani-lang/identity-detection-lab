"""Replay offline authentication logs and rank successful sign-ins for triage."""

import argparse
import csv
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from itertools import groupby
from pathlib import Path


WINDOW = timedelta(minutes=15)
MIN_TARGETS = 4
MIN_BASELINE_EVENTS = 3
SIGNAL_LABELS = {
    "success_after_spray_pattern": "Korelasi lintas akun",
    "unseen_device": "Perangkat baru",
    "unseen_utc_hour": "Jam baru",
}


@dataclass(frozen=True)
class Event:
    event_id: str
    time: datetime
    user: str
    ip: str
    outcome: str
    device: str


def load_events(path):
    events = []
    by_id = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        for row in reader:
            try:
                event_id, user, outcome, device = (
                    row[field].strip() for field in ("id", "user", "outcome", "device")
                )
                timestamp = datetime.fromisoformat(row["timestamp"])
                if not event_id or not user or timestamp.utcoffset() is None:
                    raise ValueError("id, user and timezone are required")
                if outcome not in {"success", "failure"}:
                    raise ValueError("outcome must be success or failure")
                event = Event(
                    event_id=event_id,
                    time=timestamp.astimezone(timezone.utc),
                    user=user.casefold(),
                    ip=str(ip_address(row["ip"])),
                    outcome=outcome,
                    device=device.casefold(),
                )
                if event_id in by_id:
                    if by_id[event_id] != event:
                        raise ValueError(f"conflicting events with id {event_id}")
                    continue
                by_id[event_id] = event
                events.append(event)
            except (KeyError, ValueError, TypeError, AttributeError) as error:
                raise ValueError(f"{path}:{reader.line_num}: {error}") from error
    return sorted(events, key=lambda event: (event.time, event.event_id))


def build_profiles(history):
    profiles = defaultdict(list)
    for event in history:
        if event.outcome == "success":
            profiles[event.user].append(event)
    return {
        user: ({event.device for event in events if event.device},
               {event.time.hour for event in events})
        for user, events in profiles.items()
        if len(events) >= MIN_BASELINE_EVENTS
    }


def triage(event, recent_failures, profile, threshold):
    failures_by_user = Counter(failure.user for failure in recent_failures)
    signals = {}
    evidence = []
    if (len(failures_by_user) >= MIN_TARGETS and event.user in failures_by_user
            and max(failures_by_user.values()) <= 2):
        signals["success_after_spray_pattern"] = 40
        evidence = [failure.event_id for failure in recent_failures]
    if profile is not None:
        devices, hours = profile
        if devices and event.device and event.device not in devices:
            signals["unseen_device"] = 25
        if event.time.hour not in hours:
            signals["unseen_utc_hour"] = 20
    score = sum(signals.values())
    return {
        "event_id": event.event_id,
        "timestamp": event.time.isoformat(),
        "user": event.user,
        "ip": event.ip,
        "profile_available": profile is not None,
        "signals": signals,
        "failure_evidence": evidence,
        "score": score,
        "alert": score >= threshold,
    }


def replay(history, evaluation, threshold):
    if history and evaluation and history[-1].time >= evaluation[0].time:
        raise ValueError("all baseline events must predate the evaluation period")
    profiles = build_profiles(history)
    failures = defaultdict(deque)
    timeline = deque()
    for timestamp, group in groupby(evaluation, key=lambda event: event.time):
        cutoff = timestamp - WINDOW
        while timeline and timeline[0].time < cutoff:
            expired = timeline.popleft()
            failures[expired.ip].popleft()
            if not failures[expired.ip]:
                del failures[expired.ip]
        batch = list(group)
        for event in batch:
            if event.outcome == "success":
                yield triage(event, failures.get(event.ip, ()), profiles.get(event.user), threshold)
        for event in batch:
            if event.outcome == "failure":
                failures[event.ip].append(event)
                timeline.append(event)


def load_labels(path, results):
    labels = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(labels, dict) or set(labels) != {row["event_id"] for row in results}:
        raise ValueError("evaluation requires exactly one label for every successful sign-in")
    for event_id, label in labels.items():
        if type(label) is not bool:
            raise ValueError(f"label for {event_id} must be a boolean")
    return labels


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def evaluate(results, labels, threshold):
    outcomes = {"tp": [], "fp": [], "tn": [], "fn": []}
    for result in results:
        event_id = result["event_id"]
        alert = result["score"] >= threshold
        key = ("t" if alert == labels[event_id] else "f") + ("p" if alert else "n")
        outcomes[key].append(event_id)
    tp = len(outcomes["tp"])
    fp = len(outcomes["fp"])
    fn = len(outcomes["fn"])
    return {
        "outcomes": outcomes,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "alerts_per_1000": ratio(1000 * (tp + fp), len(results)),
    }


def print_table(headers, rows):
    lines = [headers, *(tuple(map(str, row)) for row in rows)]
    widths = [max(map(len, column)) for column in zip(*lines)]
    for index, line in enumerate(lines):
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip())
        if index == 0:
            print("  ".join("-" * width for width in widths))


def percent(value):
    return f"{value:.1%}" if value is not None else "N/A"


def print_report(output):
    results = output["sign_ins"]
    alerts = sorted((row for row in results if row["alert"]), key=lambda row: -row["score"])
    print(f"Login berhasil: {len(results)} | Alert: {len(alerts)} | Threshold: {output['threshold']}")
    print()
    if alerts:
        print_table(
            ("ID", "Pengguna", "IP", "Skor", "Sinyal (poin)", "ID bukti"),
            (
                (
                    row["event_id"], row["user"], row["ip"], row["score"],
                    ", ".join(f"{SIGNAL_LABELS[signal]} +{points}"
                              for signal, points in row["signals"].items()),
                    ", ".join(row["failure_evidence"]) or "-",
                )
                for row in alerts
            ),
        )
    else:
        print("Tidak ada alert pada threshold ini.")

    print()
    if "evaluation" not in output:
        print("Tambahkan --labels untuk menghitung precision dan recall.")
        return

    summaries = output.get("threshold_comparison", [
        {"threshold": output["threshold"], **output["evaluation"]},
    ])
    rows = []
    for summary in summaries:
        outcomes = summary["outcomes"]
        alert_rate = summary["alerts_per_1000"]
        rows.append((
            summary["threshold"], len(outcomes["tp"]) + len(outcomes["fp"]),
            *(len(outcomes[key]) for key in ("tp", "fp", "tn", "fn")),
            percent(summary["precision"]), percent(summary["recall"]),
            percent(summary["f1"]), f"{alert_rate:.1f}" if alert_rate is not None else "N/A",
        ))
    print("Evaluasi berdasarkan label")
    print_table(("Threshold", "Alert", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1",
                 "Alert/1000"), rows)
    outcomes = output["evaluation"]["outcomes"]
    print(f"\nID alert palsu: {', '.join(outcomes['fp']) or '-'}")
    print(f"ID kasus terlewat: {', '.join(outcomes['fn']) or '-'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("events", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--threshold", type=int, default=60)
    parser.add_argument("--compare-thresholds", type=int, nargs="+", default=[],
                        help="evaluate additional thresholds on the same scored sign-ins")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args()
    thresholds = sorted({args.threshold, *args.compare_thresholds}, reverse=True)
    if any(not 1 <= threshold <= 85 for threshold in thresholds):
        parser.error("thresholds must be between 1 and 85")
    if args.compare_thresholds and args.labels is None:
        parser.error("--compare-thresholds requires --labels")
    try:
        results = list(replay(load_events(args.baseline), load_events(args.events), args.threshold))
        output = {"threshold": args.threshold, "sign_ins": results}
        if args.labels is not None:
            labels = load_labels(args.labels, results)
            evaluations = {threshold: evaluate(results, labels, threshold) for threshold in thresholds}
            output["evaluation"] = evaluations[args.threshold]
            if args.compare_thresholds:
                output["threshold_comparison"] = [
                    {"threshold": threshold, **summary} for threshold, summary in evaluations.items()
                ]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.format == "json":
        print(json.dumps(output, indent=2))
    else:
        print_report(output)


if __name__ == "__main__":
    main()
