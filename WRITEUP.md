# Write-up: Detection Engineering Lab

> **Authorship:** Written by AI (Claude) as a practice project.

## The problem

Writing a Sigma rule takes minutes. Knowing whether it is any good takes the rest of the work. Two failures matter:

- **It misses the obvious case.** `powershell.exe -nop -enc` with the flag at the end of the line is exactly what an attacker types, and a rule built on ` -enc ` (with a trailing space) never sees it.
- **It fires on everything.** A parent-child rule that treats any Office process starting any child as suspicious drowns the analyst, who then ignores the rule.

This project is about the second half of detection work: proving both directions, and writing down the noise that remains.

## What I built

1. **Three Sigma rules**, each mapped to ATT&CK: encoded PowerShell (T1059.001), scheduled task creation (T1053.005), and Office spawning a shell (T1059.001, T1204.002).
2. **30 sample events** across three JSONL files, using realistic Sysmon and Security log fields. 15 should fire, 15 should not.
3. **A small Sigma evaluator** in Python, so the samples actually run the rule logic instead of being checked by eye.
4. **A capture script** that reads telemetry in a real export format (Sysmon event JSON, or CSV) and produces the sample events, with the analyst's labels kept separately.
5. **Structure tests**, so a rule missing an id, a condition, or an ATT&CK tag fails before it is tested.

## Decisions worth explaining

- **The should-not-fire samples carry the value.** Anyone can write a rule and one example that matches it. The benign look-alikes are what make the tests meaningful: `-encoding utf8` versus `-enc`, `cmd.exe /c echo -enc`, Word starting Word, event 4699 versus 4698.
- **Every rule must have both directions.** A test asserts that each sample file contains at least one should-fire and one should-not-fire event, so a rule cannot be "tested" with easy cases only.
- **The matcher fails loudly.** It raises on any Sigma feature it does not implement (`|re`, `1 of sel*`, field existence). A silently permissive matcher would make every rule look correct.
- **The matcher has its own tests.** A bug in the harness that returns true for everything would make all rules pass. Testing the tester closes that hole.
- **The gap was documented, then fixed.** The first version recorded the end-of-line flag as a known gap in the sample file rather than pretending it did not exist. The fix adds a `selection_flags_at_end` selection and an `or` in the condition, and the sample flipped from "known gap" to a normal should-fire case. That is the loop the project is meant to show.
- **False positives are written into each rule.** The `falsepositives` field and the README name them: admin scripts that encode commands, deployment tools, Office add-ins that call a script on purpose, installers that create scheduled tasks. Naming them is part of the rule, not an afterthought.

## Sample events as a pipeline, not a pile of JSON

The first version of this project had hand-written sample events, and said so in the limits. The problem with that is subtle: a hand-written event proves the rule matches the fields I chose to type, in the shape I chose to type them. Real telemetry does not arrive that way. Windows event JSON wraps the fields in a list of `{"@Name", "#text"}` pairs, puts the hostname in `System` rather than `EventData`, and carries a dozen fields the rule does not care about.

So `scripts/capture.py` now turns an export into sample events. Two decisions came out of writing it:

- **Labels are a separate file, keyed by record number.** Whether an event should fire is an analyst's judgement, and no exporter can supply it. Keeping it out of the telemetry means the capture can be re-exported without losing the labels, and it means an unlabelled record is an error instead of a silent "should not fire" — the failure mode that makes a detection suite look better than it is.
- **The sample file is generated, and a test proves it.** `test_the_committed_sample_file_is_what_the_capture_produces` rebuilds the file from the stored capture and compares. Someone who edits the samples by hand now breaks a test that tells them how to regenerate it.

The capture itself is still invented. The honest claim is narrower than "captured from a live endpoint": the events are made up, but they arrive in the shape a real Sysmon export uses, and the mapping from that shape is tested. Collecting one real capture is now a file swap rather than a rewrite.

## What the sample data shows

- **Machine accounts are the bulk of scheduled task noise.** Filtering `SubjectUserName|endswith: '$'` removes the routine tasks, and the samples include a domain-qualified `CORP\SRV-0021$` to prove the filter still catches that form.
- **Encoding is not the same as encoding a command.** The rule matches the flag, not the word, and the `-encoding utf8` sample is there to keep it honest.
- **Parent-child rules need both fields.** Matching only the child (`cmd.exe`) would alert constantly; matching only the parent (Office) would alert on every document open. Both together is what makes the rule usable.

## What I learned

- A detection rule is a claim about behaviour, and a sample file is how the claim gets checked. Without the negative cases, the tests only prove the rule can match something.
- The end-of-line gap is the kind of bug that survives review, because the rule looks right and the happy-path sample passes.
- Writing the evaluator was worth it: it forced the rules to stay inside a small, explicit subset of Sigma, and it makes an unsupported rule a hard failure instead of a silent pass.

## Limits

- Synthetic captures, not collected logs. The pipeline from export to sample event is tested, but the events themselves were invented in Sysmon's shape, so the field names of a specific deployment are still unproven.
- Three rules is a demonstration, not coverage.
- No measurement against historical data, so the false-positive rate is described in prose rather than numbers.

## Next steps I would take

- Export one real capture from a lab VM running Atomic Red Team, drop it in `tests/captures/`, and label it. The script is already there; the missing piece is a machine with Sysmon on it.
- Add a rule that uses `|re`, then extend the matcher, to show what the subset costs.
- Count how often each rule fires on a week of normal lab activity, and tune from that rather than from intuition.
