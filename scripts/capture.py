#!/usr/bin/env python3
"""Turn telemetry in a real export format into the flat event shape the rules
are tested against.

Why this exists: a sample event written by hand proves the rule matches the
fields I happened to type. Telemetry from a real deployment arrives wrapped in
the exporter's own structure -- Windows event JSON has the fields buried in a
list of name/value pairs, and an EDR export is a CSV with its own headers. This
script does that unwrapping, so a rule can be tested against events that look
like the ones a collector actually produces.

    python scripts/capture.py tests/captures/sysmon_office.json \
        --format sysmon-json \
        --labels tests/captures/sysmon_office.labels.json

Supported formats:

  sysmon-json   What `Get-WinEvent ... | ConvertTo-Json` produces for Sysmon
                event 1: {"Event": {"System": {...}, "EventData": {"Data":
                [{"@Name": "Image", "#text": "..."}, ...]}}}. A single event
                object and a flat EventData map are both accepted.

  csv           Any CSV export with a header row. The columns are matched by
                name, so extra columns are ignored and a missing one is simply
                absent from the output.

Labels are a separate file, keyed by the 1-based position of the record, because
whether an event should fire is an analyst's judgement and not something an
exporter can supply. A record with no label is an error: an unlabelled sample
would quietly count as "should not fire".

Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import json
import pathlib
import sys

# The fields the rules read. Anything else in the export is dropped, so the
# sample files stay readable and a rule cannot accidentally depend on a field
# that only one exporter provides.
EVENT_FIELDS = ["Image", "CommandLine", "ParentImage", "User", "Computer"]


def _flatten_event_data(data):
    """Returns the Sysmon EventData as a plain dict.

    Handles the shapes seen in the wild:
      - {"Data": [{"@Name": "Image", "#text": "..."}, ...]}  (ConvertTo-Json)
      - {"Data": {"Image": "..."}}                            (some exporters)
      - {"Image": "..."}                                      (already flat)
    """
    if isinstance(data, dict) and "Data" in data:
        return _flatten_event_data(data["Data"])
    if isinstance(data, list):
        flat = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("@Name") or item.get("Name")
            value = item.get("#text", item.get("Value"))
            if name and value is not None:
                flat[name] = value
        return flat
    if isinstance(data, dict):
        flat = {}
        for name, value in data.items():
            if isinstance(value, dict):
                value = value.get("#text", value.get("Value"))
            if value is not None:
                flat[name] = value
        return flat
    return {}


def from_sysmon_json(record):
    """Maps one Windows event JSON record to the flat event shape."""
    event = record.get("Event", record)
    system = event.get("System") or {}
    fields = _flatten_event_data(event.get("EventData") or {})

    out = {name: fields[name] for name in EVENT_FIELDS if name in fields}
    # Sysmon puts the host in System, not in EventData.
    if "Computer" not in out and system.get("Computer"):
        out["Computer"] = system["Computer"]
    return out


def from_csv_row(row):
    """Maps one CSV row to the flat event shape, keeping the fields it has."""
    return {name: row[name] for name in EVENT_FIELDS if row.get(name)}


def load_records(path, fmt):
    """Reads an export and returns its records in the exporter's own shape."""
    path = pathlib.Path(path)
    if fmt == "sysmon-json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return [data]
        if not isinstance(data, list):
            raise ValueError(f"{path.name}: expected an event object or a list of them")
        return data
    if fmt == "csv":
        with path.open(encoding="utf-8", newline="") as handle:
            return list(csv.DictReader(handle))
    raise ValueError(f"unknown format: {fmt}")


def convert(records, fmt):
    """Returns the flat events for every record in the export."""
    if fmt == "sysmon-json":
        return [from_sysmon_json(record) for record in records]
    if fmt == "csv":
        return [from_csv_row(row) for row in records]
    raise ValueError(f"unknown format: {fmt}")


def load_labels(path):
    """Reads the analyst's labels: {"1": {"expect": true, "note": "..."}}."""
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the labels file must be an object keyed by record number")
    labels = {}
    for key, value in data.items():
        if not isinstance(value, dict) or "expect" not in value:
            raise ValueError(f"label {key} needs an 'expect' value")
        if not isinstance(value["expect"], bool):
            raise ValueError(f"label {key}: 'expect' must be true or false")
        labels[int(key)] = {"expect": value["expect"], "note": value.get("note", "")}
    return labels


def build_samples(events, labels):
    """Pairs each event with its label, refusing to emit an unlabelled one."""
    samples = []
    for position, event in enumerate(events, 1):
        if position not in labels:
            raise ValueError(f"record {position} has no label, so it cannot be a sample")
        samples.append({
            "expect": labels[position]["expect"],
            "note": labels[position]["note"],
            "event": event,
        })
    extra = sorted(set(labels) - set(range(1, len(events) + 1)))
    if extra:
        raise ValueError(f"labels for records that do not exist: {extra}")
    return samples


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", help="the export to read")
    parser.add_argument("--format", required=True, choices=["sysmon-json", "csv"])
    parser.add_argument("--labels", required=True, help="JSON file of expect/note per record number")
    parser.add_argument("--out", help="write here instead of standard output")
    args = parser.parse_args(argv)

    try:
        events = convert(load_records(args.path, args.format), args.format)
        samples = build_samples(events, load_labels(args.labels))
    except (OSError, ValueError, json.JSONDecodeError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    text = "".join(json.dumps(sample, ensure_ascii=False) + "\n" for sample in samples)
    if args.out:
        pathlib.Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    fire = sum(1 for sample in samples if sample["expect"])
    print(f"{len(samples)} samples: {fire} should fire, {len(samples) - fire} should not", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
