# Detection Engineering Lab

Three Sigma rules for Windows endpoints, mapped to MITRE ATT&CK, each tested against sample events it should fire on and events it should stay quiet on. The tests run on every push.

> **Authorship:** Written by AI (Claude) as a practice project. The rules are examples, not tuned production detections.

## The problem

A detection rule is easy to write and hard to trust. A rule that fires on everything is noise, and a rule that misses the obvious case is worse than none, because people stop reading the alerts. The work is not the pattern: it is proving the rule fires when it should, stays quiet when it shouldn't, and knowing which benign activity will still trip it.

This lab takes three real techniques and does that work for each one: a rule, sample events in both directions, and a note on the false positives it will raise anyway.

## Rules

| Rule | Technique | Data source | Fires on |
|---|---|---|---|
| `proc_creation_encoded_powershell.yml` | T1059.001 PowerShell | Sysmon event 1 | PowerShell started with an encoded-command flag |
| `scheduled_task_creation.yml` | T1053.005 Scheduled Task | Security event 4698 | A task created by a person rather than a machine account |
| `office_spawns_shell.yml` | T1059.001, T1204.002 | Sysmon event 1 | Word, Excel, Outlook or PowerPoint starting a shell or script host |

## The sample data

`tests/sample_events/` holds one JSONL file per rule, with **30 events** in total: 15 that should fire and 15 that should not. They use the fields a real Sysmon or Security log would carry (`Image`, `CommandLine`, `ParentImage`, `User`, `Computer`, `EventID`, `SubjectUserName`, `TaskName`), so the events look like a small company's endpoints rather than bare minimum test data.

The should-not-fire events are the interesting half. They include benign look-alikes on purpose:

- `-encoding utf8` is not `-enc`, and a rule that confuses the two would alert on every script that sets text encoding.
- `cmd.exe /c echo -enc` mentions the flag but is not PowerShell.
- Word starting Word, or PowerShell starting Word, is normal activity that a sloppy parent-child rule would flag.
- Event 4699 (task deleted) and 4702 (task updated) sit next to 4698 and are easy to match by accident.

## Where the events come from

Hand-written sample events prove that a rule matches the fields I happened to type. Real telemetry arrives wrapped in the collector's own structure: Windows event JSON buries the fields in a list of name/value pairs, and an EDR export is a CSV with its own headers.

`scripts/capture.py` does that unwrapping. It reads an export in one of two formats and writes the flat event shape the rules are tested against:

```bash
python scripts/capture.py tests/captures/sysmon_office.json \
    --format sysmon-json \
    --labels tests/captures/sysmon_office.labels.json \
    --out tests/sample_events/office_spawns_shell.jsonl
```

- `sysmon-json` is what `Get-WinEvent ... | ConvertTo-Json` produces for Sysmon event 1. A single event object, a list, and a flat `EventData` map are all accepted.
- `csv` matches columns by name, so extra columns are ignored and a missing one is simply absent.

Whether an event should fire is an analyst's judgement, so it lives in a **separate labels file**, keyed by record number. A record with no label is an error rather than a silent "should not fire", which is the mistake that makes a detection suite look better than it is.

`tests/sample_events/office_spawns_shell.jsonl` is generated this way, and `tests/test_capture.py` regenerates it from the stored capture and compares. If someone edits that sample file by hand, the test fails and says how to rebuild it.

The capture itself is still synthetic — the events are invented, in the shape a real Sysmon export uses. That is a smaller claim than "captured from a live endpoint", and the limitation section says so.

## A gap that was found and fixed

The first version of the encoded PowerShell rule looked for ` -enc `, ` -ec ` and ` -EncodedCommand `, each with a trailing space. That misses a command line that ends with the flag: `powershell.exe -nop -enc`. The sample file recorded this as a known gap instead of hiding it.

The rule now has a second flag selection that matches the flag at the end of the line, and the condition is `selection_image and (selection_flags or selection_flags_at_end)`. The sample that used to be marked "known gap" is now a normal should-fire case, so the fix is proven by the tests rather than claimed.

## Running the checks

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

Four kinds of check run:

- `tests/test_rules.py` checks that each rule has the parts a Sigma rule needs: title, id, status, logsource, detection, level, an ATT&CK tag, and a condition.
- `tests/test_rule_matching.py` runs each rule against its sample events.
- The same file also tests the matcher itself, so a bug in the test harness fails loudly instead of quietly passing every rule.
- `tests/test_capture.py` checks the capture script and proves the office-spawns sample file is still what the capture produces.

Each rule must have a sample file, and each sample file must contain both should-fire and should-not-fire events, so a rule cannot be "tested" with only easy cases.

The matcher supports the Sigma syntax these rules use: equality, `contains`, `startswith`, `endswith`, lists, and `and` / `or` / `not` with parentheses. It is not the full Sigma engine. Anything it does not support raises an error, so an unsupported rule fails instead of passing by accident.

The same checks also run automatically on every push and pull request through GitHub Actions (`.github/workflows/tests.yml`).

## Threat model

- **Assets:** Windows workstations and two file servers in a test lab.
- **Threats covered:** encoded PowerShell execution, scheduled task persistence, and a malicious document that starts a shell.
- **Out of scope:** network detection, cloud logs, EDR tuning, and credential access.
- **Assumption:** logs are collected with Sysmon (process creation) and the Windows Security log.

## Layout

```
detections/sigma/   Sigma rules, one per technique
tests/sample_events/ Sample events per rule, should-fire and should-not-fire
tests/captures/     Telemetry in a real export format, plus the analyst's labels
tests/              Structure checks, the matcher, the capture script, and their own tests
tests/atomic/       Notes on running Atomic Red Team tests
scripts/capture.py  Turns an export into sample events
attack_mapping.md   Rule-to-technique table
WRITEUP.md          What the project shows and what it doesn't
LEARNING.md         Walkthrough of the rules and tests
```

## Safety

Run Atomic Red Team tests only in an isolated lab VM that you own. Never run them on production or someone else's machine.

## Limitations

- The rules are not tuned for a real environment. Each one lists the false positives it will still raise, and none of them has been run against real telemetry.
- The sample events are synthetic. They arrive in Sysmon's real export shape and are reproducible from the stored capture, but they were not collected from a live endpoint, so they prove the logic and the field names of one exporter, not a specific deployment.
- The capture script reads two formats. A collector that writes something else needs a new reader, which is a small change but not a free one.
- The matcher is a small subset of Sigma. A rule using `|re`, `1 of sel*`, or field-existence checks will fail rather than run.
- Three rules and three techniques is a demonstration, not coverage. Real detection content needs dozens of rules and a way to measure them against historical logs.
