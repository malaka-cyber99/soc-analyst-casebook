# SOC Analyst Casebook

Documented intrusion investigations worked end to end on network, endpoint and email evidence,
each written up as a case an analyst could hand to an incident responder. Detection gaps found
during a case are closed with a Sigma rule, tested against the telemetry that exposed the gap.

Ongoing — new cases added weekly.

## Case index

| # | Case | Evidence source | ATT&CK techniques | Verdict |
| --- | --- | --- | --- | --- |
| 01 | NetSupport Manager RAT beaconing | pcap | T1219, T1071.001, T1571, T1001 | True positive |
| 02 | EXE delivered by curl over cleartext HTTP | pcap | T1105, T1071.001, T1571, T1059 | True positive |
| 03 | XLoader exfiltration over cleartext HTTP | pcap | T1071.001, T1041, T1132.001, T1001.003 | True positive |
| 03 | XLoader exfiltration over cleartext HTTP | pcap | T1071.001, T1041, T1132.001, T1001.003 | True positive |
| 04 | [KongTuke ClickFix → Node.js RAT](cases/case-04-kongtuke-clickfix.md) | 2026-09-11 | T1189, T1204.004, T1127, T1008 | Drive-by → fake CAPTCHA → signed Node.js runtime → three 48s C2 beacons |
<<<<<<< HEAD
=======

>>>>>>> 1e2d1c1 (Case 02: EXE retrieved by curl from 107.175.82[.]242:9000)
## Repository layout

| Path | Contents |
| --- | --- |
| `cases/` | One markdown report per investigation, `_template.md` is the report format |
| `sigma-rules/` | Detection rules written from gaps found in the cases |
| `sigma-rules/tests/` | The telemetry each rule was tested against, and the result |
| `lab/` | How the lab is built: hosts, telemetry configuration, reproduction steps |
| `attack-coverage/` | ATT&CK Navigator layer and the running list of detection gaps |
| `screenshots/` | Evidence images referenced by the cases |

## Method

Every case follows the same template: alert, triage decision, investigation with the exact queries
used, timeline, evidence, ATT&CK mapping, impact, containment, detection gap, lessons learned.
Where an exercise publishes answers, they are read only after the case is written, and anything
missed is recorded in that case's lessons learned.

## Tooling

Wireshark, Zeek, Suricata, Sysmon, Atomic Red Team, Sigma, MITRE ATT&CK Navigator.
All evidence is generated in an isolated lab or taken from published capture sets.
