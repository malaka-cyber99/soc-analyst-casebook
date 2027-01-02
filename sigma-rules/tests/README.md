# Rule validation

A rule that has never been run is a guess. This directory records what each rule
was tested against and what it did, so the claim in the top-level README is
checkable rather than asserted.

## Current status

**No rule has been validated yet.** The rules in `../` were derived by hand from
the case 04 packet capture and are all marked `status: experimental`.

The blocker is telemetry. Case 04 gave network evidence only — a pcap. Three of
the seven rules need Windows endpoint logs that this casebook does not yet
produce.

## Plan

**Stage 1 — network rules, from the existing captures**

A Security Onion import node ingests a pcap with `so-import-pcap` and produces
Zeek and Suricata logs from it. The four network rules can then be converted and
run against the logs generated from the case 01–04 captures.

| Rule | Expected on case 04 | Expected on cases 01–03 |
| --- | --- | --- |
| Repeated resolution failures | fires — three non-resolving domains | no fire |
| Node.js runtime fetched | fires — nodejs.org, registry.npmjs.org | no fire |
| Low-reputation TLD | fires — aatthews.cfd | no fire |
| KongTuke C2 domains | fires | no fire |

Cases 01–03 are the negative control. A rule that fires on all four captures is
matching something generic and needs narrowing.

**Stage 2 — endpoint rules, from a lab detonation**

The RunMRU, conhost-headless and user-writable-path rules need Sysmon output from
a Windows host. Atomic Red Team covers the relevant techniques:

| Rule | Atomic test |
| --- | --- |
| Suspicious command in Run dialog MRU | T1204.004 |
| Node.js through conhost headless | manual — run the documented launch string |
| Node.js from user-writable path | manual — copy node.exe to AppData and execute |

**Stage 3 — false positive baseline**

Run the rules over a week of normal lab telemetry with no simulated attack. Record
how often each fires on benign activity. A rule with an unworkable false positive
rate gets tuned or dropped, and the decision is recorded here.

## Recording format

Once a rule is tested, add a file named after it:

```
tests/<rule-filename>.md

  Rule:        <title>
  Tested:      <date>
  Backend:     <sigma convert target>
  Telemetry:   <what it was run against>
  True positive:   fired / did not fire
  False positives: <count over what period>
  Verdict:     keep / tune / drop
  Notes:
```

The index in `../README.md` moves from `pending` to the test date only after the
corresponding file exists here.
