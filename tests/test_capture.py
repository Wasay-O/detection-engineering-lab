# Tests for the capture script, which turns a real export format into the flat
# event shape the rules are tested against.
#
# The one that matters most is test_the_committed_sample_file_is_what_the_capture_produces:
# it regenerates a sample file from the stored capture and checks the committed
# file is still what the script produces. That makes the sample events
# reproducible instead of typed.

import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))

import capture  # noqa: E402
from test_rule_matching import evaluate, load_rule  # noqa: E402

CAPTURE_DIR = HERE / "captures"
SAMPLE_DIR = HERE / "sample_events"
RULE_DIR = HERE.parent / "detections" / "sigma"

SYSMON_CAPTURE = CAPTURE_DIR / "sysmon_office.json"
SYSMON_LABELS = CAPTURE_DIR / "sysmon_office.labels.json"
OFFICE_RULE = RULE_DIR / "office_spawns_shell.yml"
OFFICE_SAMPLES = SAMPLE_DIR / "office_spawns_shell.jsonl"


def generated_samples():
    events = capture.convert(capture.load_records(SYSMON_CAPTURE, "sysmon-json"), "sysmon-json")
    return capture.build_samples(events, capture.load_labels(SYSMON_LABELS))


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---- Reading the export ----------------------------------------------------

def test_sysmon_event_data_becomes_flat_fields():
    record = capture.load_records(SYSMON_CAPTURE, "sysmon-json")[0]
    event = capture.from_sysmon_json(record)
    assert event["Image"].endswith("powershell.exe")
    assert event["ParentImage"].endswith("WINWORD.EXE")
    assert event["User"] == "CORP\\alice.reyes"
    # The host lives in System, not in EventData.
    assert event["Computer"] == "WS-0142"


def test_unused_fields_are_dropped():
    record = capture.load_records(SYSMON_CAPTURE, "sysmon-json")[0]
    event = capture.from_sysmon_json(record)
    assert set(event) <= set(capture.EVENT_FIELDS)
    assert "ProcessId" not in event
    assert "UtcTime" not in event


def test_a_flat_event_data_map_is_accepted():
    record = {"Event": {"System": {"Computer": "WS-9000"}, "EventData": {"Image": "C:\\t\\cmd.exe", "User": "CORP\\x"}}}
    assert capture.from_sysmon_json(record) == {"Image": "C:\\t\\cmd.exe", "User": "CORP\\x", "Computer": "WS-9000"}


def test_a_bare_record_without_the_event_wrapper_is_accepted():
    record = {"EventData": {"Data": [{"@Name": "Image", "#text": "C:\\t\\cmd.exe"}]}}
    assert capture.from_sysmon_json(record) == {"Image": "C:\\t\\cmd.exe"}


def test_a_single_event_object_is_read_as_one_record(tmp_path):
    single = json.loads(SYSMON_CAPTURE.read_text(encoding="utf-8"))[0]
    path = tmp_path / "single_event.json"
    path.write_text(json.dumps(single), encoding="utf-8")
    assert len(capture.load_records(path, "sysmon-json")) == 1


def test_csv_exports_are_matched_by_column_name(tmp_path):
    path = tmp_path / "export.csv"
    path.write_text(
        "Computer,User,Image,CommandLine,Extra\n"
        "WS-0001,CORP\\\\ana,C:\\\\Windows\\\\System32\\\\cmd.exe,cmd.exe /c whoami,ignored\n",
        encoding="utf-8",
    )
    events = capture.convert(capture.load_records(path, "csv"), "csv")
    assert events == [{
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": "CORP\\ana",
        "Computer": "WS-0001",
    }]


def test_an_unknown_format_is_rejected():
    with pytest.raises(ValueError, match="unknown format"):
        capture.convert([], "splunk")


# ---- Labels ----------------------------------------------------------------

def test_labels_are_keyed_by_record_number():
    labels = capture.load_labels(SYSMON_LABELS)
    assert labels[1]["expect"] is True
    assert labels[4]["expect"] is False
    assert labels[4]["note"]


def test_a_missing_label_is_an_error():
    events = [{"Image": "a"}, {"Image": "b"}]
    with pytest.raises(ValueError, match="record 2 has no label"):
        capture.build_samples(events, {1: {"expect": True, "note": ""}})


def test_a_label_for_a_record_that_does_not_exist_is_an_error():
    events = [{"Image": "a"}]
    labels = {1: {"expect": True, "note": ""}, 2: {"expect": False, "note": ""}}
    with pytest.raises(ValueError, match="do not exist"):
        capture.build_samples(events, labels)


def test_a_label_must_be_true_or_false(tmp_path):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"1": {"expect": "yes"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="must be true or false"):
        capture.load_labels(path)


# ---- The capture and the rule agree ---------------------------------------

def test_the_rule_fires_on_the_captured_events_as_labelled():
    rule = load_rule(OFFICE_RULE)
    for position, sample in enumerate(generated_samples(), 1):
        got = evaluate(rule, sample["event"])
        assert got == sample["expect"], f"capture record {position}: expected {sample['expect']}, got {got}"


def test_the_committed_sample_file_is_what_the_capture_produces():
    # If this fails, the sample file was edited by hand. Regenerate it with:
    #   python scripts/capture.py tests/captures/sysmon_office.json \
    #       --format sysmon-json --labels tests/captures/sysmon_office.labels.json \
    #       --out tests/sample_events/office_spawns_shell.jsonl
    assert read_jsonl(OFFICE_SAMPLES) == generated_samples()


def test_the_capture_has_both_kinds_of_event():
    expects = {sample["expect"] for sample in generated_samples()}
    assert expects == {True, False}
