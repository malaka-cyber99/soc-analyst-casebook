# Detection rules

Sigma rules written from gaps found during the cases in `../cases/`. Each rule
names the case that produced it and the reason the existing controls missed it.

Sigma is a vendor-neutral YAML format for detection logic. One rule converts to
Splunk SPL, Elastic KQL, a Wazuh rule or a Security Onion query with
`sigma convert`, so the logic outlives any particular SIEM.

## Index

| Rule | Source case | Log source | Level | Tested |
| --- | --- | --- | --- | --- |
| [Suspicious command in Run dialog MRU](endpoint/registry_runmru_clickfix.yml) | 04 | Sysmon 13 / registry_set | high | pending |
| [Node.js launched through conhost headless](endpoint/process_conhost_headless_node.yml) | 04 | Sysmon 1 / process_creation | critical | pending |
| [Node.js running from user-writable path](endpoint/process_node_from_user_writable_path.yml) | 04 | Sysmon 1 / process_creation | medium | pending |
| [Repeated resolution failures from one host](network/dns_nxdomain_burst_correlation.yml) | 04 | Zeek dns | high | pending |
| [Node.js runtime fetched by non-developer host](network/dns_nodejs_runtime_fetch.yml) | 04 | Sysmon 22 / dns_query | medium | pending |
| [Low-reputation TLD queried](network/dns_low_reputation_tld.yml) | 04 | Sysmon 22 / dns_query | low | pending |
| [KongTuke C2 infrastructure, case 04](network/dns_kongtuke_c2_case04.yml) | 04 | Sysmon 22 / dns_query | critical | pending |

Validation status is tracked in [tests/](tests/). Nothing here is marked tested
until it has been run against the telemetry that produced it.

## What case 04 changed

Case 04 was a KongTuke ClickFix infection delivering a Node.js-based RAT. Nothing
in a standard perimeter stack would have stopped it:

- no attachment — the user reached a compromised legitimate site
- no exploit — the user pasted the command into the Run dialog themselves
- no unsigned binary — the payload is the official Node.js runtime
- no plaintext — every channel was TLS

Signature matching had nothing to match on. Every rule above therefore keys on
**context** rather than on a bad artefact: this host running this tool, this
host failing this many lookups, this command in this registry key.

## Two kinds of rule

**Behavioural** rules describe what the attack *does*. They survive infrastructure
rotation and usually catch the next campaign that works the same way. The RunMRU,
conhost-headless and NXDOMAIN-burst rules are of this kind and are the ones worth
maintaining.

**Indicator** rules list the specific domains or hashes seen in one incident. They
are exact and cheap, and they expire the moment the operator registers new domains.
`dns_kongtuke_c2_case04.yml` is one, kept for retrospective hunting rather than
forward detection.

A detection set made only of indicator rules looks busy and catches nothing new.

## What Sigma cannot express

The fourth gap recorded in case 04 was **fixed-interval beaconing**: three C2
domains contacted every 48 seconds with a near-constant payload size. It was the
most unambiguous machine-generated behaviour in the capture, and it is not
expressible here.

Sigma matches fields within an event, and its correlation types count, aggregate
or chain events. None of them measure the *variance of the interval between*
events, which is what separates a beacon from ordinary browsing.

This belongs in a different tool:

- a Zeek script, or RITA, which is purpose-built for beacon scoring
- an Elastic transform or a scheduled SIEM query computing interval standard
  deviation grouped by `src_ip` and SNI
- Security Onion's own hunt queries over `conn.log`

Recorded here rather than forced into a rule that would not work. Knowing the
boundary of a tool is part of using it.

## Deployment notes

Three rules need tuning against the estate before they are useful:

- `dns_nodejs_runtime_fetch.yml` — meaningless until developer hosts are excluded
- `process_node_from_user_writable_path.yml` — extend `filter_known_good` with the
  approved Electron applications
- `dns_low_reputation_tld.yml` — a hunting lead, not an alert; pair with domain-age
  enrichment

The endpoint rules assume Sysmon with the SwiftOnSecurity configuration. Registry
event 13 and DNS event 22 must both be enabled; the stock config covers event 1.
