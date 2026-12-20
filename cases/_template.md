# Case NN — <short descriptive title>

| | |
| --- | --- |
| **Case ID** | NN |
| **Date analysed** | YYYY-MM-DD |
| **Evidence source** | pcap / Sysmon + Windows event logs / email / combined |
| **Severity** | Low / Medium / High / Critical |
| **Verdict** | True positive / False positive / Benign-but-suspicious |
| **Status** | Closed / Open |

## 1. Summary

One paragraph, written last. What happened, to which host, who was affected, and what was done
about it. A reader who stops here should still know the outcome.

## 2. Alert

What started the investigation — the rule or signature that fired, the raw alert text or the
signature name, the timestamp, and the source and destination involved.

```
<paste the raw alert / signature hit here>
```

## 3. Triage decision

Why this was escalated or closed, decided before the deep investigation. State the reasoning, not
just the conclusion: what about this alert is abnormal for this environment?

- **Verdict:** 
- **Severity and why:** 
- **What would have made this a false positive:** 

## 4. Investigation

The steps taken, in order. Every step records the query or filter used and what it returned — so the
work can be repeated by someone else.

### Step 1 — <what you were trying to establish>

**Filter / query:**
```
<wireshark display filter, SIEM query, or command>
```

**Found:**

### Step 2 — <...>

**Filter / query:**
```
```

**Found:**

## 5. Timeline

All times in UTC.

| Time | Event | Evidence |
| --- | --- | --- |
| HH:MM:SS | | |
| HH:MM:SS | | |

## 6. Evidence

The concrete artefacts, with the field names they came from. Indicators go here, not in prose.

| Type | Value | Where it came from |
| --- | --- | --- |
| Host | | |
| User account | | |
| Process | | |
| File hash | | |
| Domain | | |
| IP | | |

Screenshots: `screenshots/case-NN-*.png`

## 7. ATT&CK mapping

| Tactic | Technique | ID | Evidence for this mapping |
| --- | --- | --- | --- |
| | | T#### | |

## 8. Impact

What the activity actually achieved on this host and this network. Be specific about what is known
and what is not: code execution, persistence, credential access, data accessed, lateral movement
attempted or succeeded. Say plainly where the evidence runs out.

## 9. Containment and remediation

| Action | Why | Priority |
| --- | --- | --- |
| | | Immediate / Short term / Follow-up |

## 10. Detection gap

Was this caught, partly caught, or missed? If something was missed, the rule that would have caught
it goes here and in `sigma-rules/`.

- **What fired:** 
- **What did not fire and should have:** 
- **Rule written:** `sigma-rules/<file>.yml`
- **Tested against:** <which telemetry / pcap, and whether it fired>
- **False positives seen while tuning:** 

## 11. Lessons learned

What was learned doing this case — including what was got wrong on the first pass. If the exercise
had published answers, what was missed and why goes here.
