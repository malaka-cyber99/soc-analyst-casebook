# SOC Analyst Casebook

Documented intrusion investigations worked end to end on network, endpoint and email evidence,
each written up as a case an analyst could hand to an incident responder. Detection gaps found
during a case are closed with a Sigma rule in `sigma-rules/`; each rule's validation status is
recorded in `sigma-rules/tests/`.

## Case index

| # | Case | Evidence source | ATT&CK techniques | Verdict |
| --- | --- | --- | --- | --- |
| 01 | NetSupport Manager RAT beaconing | pcap | T1219, T1071.001, T1571, T1001 | True positive |
| 02 | EXE delivered by curl over cleartext HTTP | pcap | T1105, T1071.001, T1571, T1059 | True positive |
| 03 | XLoader exfiltration over cleartext HTTP | pcap | T1071.001, T1041, T1132.001, T1001.003 | True positive |
| 04 | [KongTuke ClickFix → Node.js RAT](cases/case-04-kongtuke-clickfix.md) | pcap | T1189, T1204.004, T1127, T1008 | True positive |
| 05 | [NetSupport RAT, second victim](cases/case-05-netsupport-lucky-turkey.md) | pcap | T1219, T1071.001, T1571, T1105, T1001 | True positive | 
| 06 | [Lumma Stealer — browser fingerprinting](cases/case-06-lumma-stealer.md) | pcap | T1082, T1119, T1041, T1071.001, T1070 | True positive |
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
