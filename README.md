# SOC Analyst Casebook

Documented intrusion investigations worked end to end on network, endpoint and email evidence,
each written up as a case an analyst could hand to an incident responder. Detection gaps found
during a case are closed with a Sigma rule, tested against the telemetry that exposed the gap.

Ongoing — new cases added weekly.

## Case index

| # | Case | Evidence source | ATT&CK techniques | Verdict |
| --- | --- | --- | --- | --- |
| 01 | NetSupport Manager RAT beaconing | pcap | T1219, T1071.001, T1571, T1001 | True positive |
| 02 | | pcap | | |
| 03 | | pcap | | |

## Repository layout

| Path | Contents |
| --- | --- |
| `cases/` | One markdown report per investigation, `_template.md` is the report format |
| `sigma-rules/` | Detection rules written from gaps found in the cases |
| `sigma-rules/tests/` | The telemetry each rule was tested against, and the result |
| `lab/` | How the lab is built: hosts, telemetry configuration, reproduction steps |
| `attack-coverage/` | ATT&CK Navigator layer and the running list of detection gaps |
| `screenshots/` | Evidence images referenced by the cases |

## Lab

<!-- Filled in on day 2: hosts, SIEM, telemetry sources, how to rebuild it -->

## Detection coverage

<!-- Filled in on day 5: Navigator layer screenshot, techniques covered, tactics covered -->

## Method

Every case follows the same template: alert, triage decision, investigation with the exact queries
used, timeline, evidence, ATT&CK mapping, impact, containment, detection gap, lessons learned.
Where an exercise publishes answers, they are read only after the case is written, and anything
missed is recorded in that case's lessons learned.

## Tooling

Wireshark, Zeek, Suricata, Sysmon, Atomic Red Team, Sigma, MITRE ATT&CK Navigator.
All evidence is generated in an isolated lab or taken from published capture sets.
