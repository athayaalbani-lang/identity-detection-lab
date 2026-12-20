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


def evaluate(results, path):
    labels = json.loads(path.read_text(encoding="utf-8"))
    if set(labels) != {result["event_id"] for result in results}:
        raise ValueError("evaluation requires exactly one label for every successful sign-in")
    outcomes = {"tp": [], "fp": [], "tn": [], "fn": []}
    for result in results:
        event_id = result["event_id"]
        label = labels[event_id]
        if type(label) is not bool:
            raise ValueError(f"label for {event_id} must be a boolean")
        key = ("t" if result["alert"] == label else "f") + ("p" if result["alert"] else "n")
        outcomes[key].append(event_id)
    tp = len(outcomes["tp"])
    fp = len(outcomes["fp"])
    fn = len(outcomes["fn"])
    return {
        "outcomes": outcomes,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("events", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--threshold", type=int, default=60)
    args = parser.parse_args()
    if not 1 <= args.threshold <= 85:
        parser.error("threshold must be between 1 and 85")
    try:
        results = list(replay(load_events(args.baseline), load_events(args.events), args.threshold))
        output = {"threshold": args.threshold, "sign_ins": results}
        if args.labels is not None:
            output["evaluation"] = evaluate(results, args.labels)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
