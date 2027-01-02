# Case 04 — KongTuke ClickFix leading to Node.js-based RAT

| | |
|---|---|
| **Case ID** | 04 |
| **Analyst** | Malaka |
| **Date of analysis** | 2027-01-02 |
| **Incident date** | 2026-09-11 |
| **Capture window (UTC)** | 2026-09-11 20:05:55 → 20:27:05 (21m 09s) |
| **Affected host** | 10.9.11.135 / DESKTOP-6T17ZFM |
| **Affected user** | OVERHANDS\gmcdowell (Gabriel McDowell) |
| **Classification** | True positive — confirmed malware infection |
| **Severity** | High |
| **Status** | Closed — host rebuild recommended |
| **Source** | malware-traffic-analysis.net, 2026-09-11 ("Kongtuke rebuke!") |

---

## 1. Summary

On 2026-09-11 at 20:05:55 UTC, a workstation on the OVERHANDS domain visited a
legitimate but compromised website. Within half a second the page pulled in a
script from an attacker-controlled domain on a low-cost TLD. Roughly 37 seconds
later the host began contacting three previously unseen domains on a fixed
48-second interval, and downloaded the official Node.js runtime directly from
`nodejs.org`, followed by packages from `registry.npmjs.org`.

The 37-second gap with no network activity is the signature of a **ClickFix**
lure: a fake "verify you are human" page instructs the user to press Windows+R
and paste a command. No exploit and no malicious attachment are involved — the
user performs the execution step by hand, which is why no perimeter control
fires.

The payload is not a malicious executable. The attacker downloads the genuine,
Microsoft-signed Node.js binary and runs malicious JavaScript under it. This
matches publicly reported KongTuke / Woodgnat tradecraft, in which the legitimate
Node.js developer package is installed from official repositories so that
`node.exe` — a signed developer tool — carries the execution.

The host should be treated as fully compromised: the RAT runs with the user's
privileges and the credentials of `gmcdowell` should be considered exposed.

---

## 2. Alert

Simulated SOC alert:

> **Unusual DNS failure volume — 10.9.11.135**
> Host has issued 40+ queries to three non-resolving external domains in a
> 20-minute window. Pattern consistent with command-and-control fallback.

---

## 3. Triage decision

Escalated. Three separate domains returning NXDOMAIN, queried repeatedly on a
regular cadence, is not behaviour any legitimate application produces. A normal
client stops after a failed lookup; retrying a dead domain on a timer means a
hardcoded list is being worked through.

---

## 4. Investigation

### 4.1 Establish capture scope

`Statistics → Capture File Properties`

Packet timestamps are shown in local time by default. `View → Time Display
Format → UTC Date and Time of Day` was set first; local time here is UTC+05:30,
which also shifts the date (local 2026-09-12 01:35 = UTC 2026-09-11 20:05).

| | |
|---|---|
| First packet | 2026-09-11 20:05:55 UTC |
| Last packet | 2026-09-11 20:27:05 UTC |
| Packets | 73,779 |
| Bytes | 58,303,914 |

![Capture File Properties — 73,779 packets over 21 minutes](images/case-04/01-capture-properties.png)

*Capture File Properties — 73,779 packets over 21 minutes*

### 4.2 Find the anomaly

`Statistics → Protocol Hierarchy`

Compared **% Packets** against **% Bytes** looking for a mismatch.

| Protocol | % Packets | % Bytes |
|---|---|---|
| TLS | 32.5 | 76.3 |
| HTTP | 0.3 | 0.1 |
| **Data** | **0.6** | **9.4** |

![Protocol Hierarchy — Data carries 9.4% of bytes on 0.6% of packets](images/case-04/02-protocol-hierarchy.png)

*Protocol Hierarchy — Data carries 9.4% of bytes on 0.6% of packets*

`Data` is Wireshark's label for TCP payload it cannot identify as any known
protocol. 469 packets carrying 5,470,088 bytes — a fifteenfold mismatch between
share of packets and share of bytes. Everything else was proportionate.

### 4.3 Inspect the unidentified traffic

```
data
```

All 469 packets flow **inbound** to 10.9.11.135 on source port 443, from two
external addresses:

| Source | Resolved later as |
|---|---|
| 104.16.212.131 | `nodejs.org` |
| 172.67.180.55 | `opscast3707.net` |

![All 469 unidentified-payload packets flow inbound to 10.9.11.135 on source port 443](images/case-04/03-data-filter.png)

*All 469 unidentified-payload packets flow inbound to 10.9.11.135 on source port 443*

Port 443 would normally be dissected as TLS. Wireshark lost record
synchronisation on these streams, so the payload fell through to `Data`. This
identified 10.9.11.135 as the host of interest before any host-identification
step was run.

### 4.4 Identify the host — DHCP unavailable

```
dhcp
```

Zero packets. The capture spans 21 minutes and no lease renewal occurred inside
it, so the usual primary source for hostname, IP and MAC together was not
available. Fallbacks used instead:

| Filter | Present |
|---|---|
| `dhcp` | 0 |
| `kerberos.CNameString` | 14 |
| `nbns` | 14 |
| `browser` | 101 |

![The dhcp filter returns zero packets — no lease renewal inside the capture window](images/case-04/04-dhcp-empty.png)

*The dhcp filter returns zero packets — no lease renewal inside the capture window*

### 4.5 User account and hostname — Kerberos

```
kerberos.CNameString
```

14 packets, all with CNameString `gmcdowell`, exchanged between 10.9.11.135 and
10.9.11.2 on port 88.

No machine account (`HOSTNAME$`) appeared. The hostname was recovered instead
from the optional `addresses` field of the AS-REQ, which Windows populates with
the client's NetBIOS name:

```
req-body
  realm: OVERHANDS
  addresses: 1 item DESKTOP-6T17ZFM<20>
```

![14 Kerberos packets, every one with CNameString gmcdowell](images/case-04/05-kerberos-cname.png)

*14 Kerberos packets, every one with CNameString gmcdowell*

![The AS-REQ addresses field carries the NetBIOS name DESKTOP-6T17ZFM](images/case-04/06-kerberos-addresses.png)

*The AS-REQ addresses field carries the NetBIOS name DESKTOP-6T17ZFM*

`<20>` is the NetBIOS suffix for the Server service, not part of the name.

### 4.6 MAC address

```
ip.src == 10.9.11.135
```

An **outbound** packet was chosen deliberately. On inbound traffic from the
internet the source MAC belongs to the gateway, not the host.

```
Ethernet II, Src: Intel_7a:29:1e (08:d4:0c:7a:29:1e),
             Dst: Dell_fc:24:5d  (18:03:73:fc:24:5d)
```

![Outbound packet — Ethernet source is the host's own Intel NIC](images/case-04/07-mac-address.png)

*Outbound packet — Ethernet source is the host's own Intel NIC*

The destination here is the domain controller's own NIC rather than the gateway,
because 10.9.11.2 is on the same LAN segment.

### 4.7 Full name — SAMR

```
samr
```

200 packets. The `QueryUserInfo response` frames carry the populated user record:

```
samr_UserInfo → Info21 → Full Name
  Name Len: 32
  Full Name: Gabriel McDowell
  Last Logon: 2026-09-11 18:29:11 UTC
  Last Password Change: 2026-09-11 18:15:08 UTC
```

![SAMR QueryUserInfo response — Full Name: Gabriel McDowell](images/case-04/08-samr-fullname.png)

*SAMR QueryUserInfo response — Full Name: Gabriel McDowell*

Searching for the string directly also works (`Ctrl+F` → Packet bytes → String →
**Narrow & Wide**); the "wide" option is required because Windows stores these
strings as UTF-16.

### 4.8 Domain inventory

```
dns
```

256 packets. Three distinct groups emerged.

**Repeatedly NXDOMAIN** — queried throughout the capture, never resolving:

```
opsbox8097.com
hostjob3862.net
globalcert8618.net
```

**Resolved, attacker-controlled:**

| Domain | Resolved to |
|---|---|
| `aatthews.cfd` | 172.67.205.86, 104.21.22.148 |
| `winrun2915.com` | 104.21.91.138, 172.67.221.70 |
| `logincrypt8338.com` | 172.67.214.168, 104.21.42.254 |
| `opscast3707.net` | 172.67.180.55, 104.21.43.143 |
| `www` / `soft` / `jaw.xos-aploq.com` | 172.67.155.32, 104.21.34.58 |
| `gets` / `www.bert-hits.com` | 172.67.220.220, 104.21.24.220 |
| `second.bert-hits.com` | 146.70.139.165 |
| `start` / `now.comonto-rsr.com` | 62.3.53.87 |
| `firt.comonto-rsr.com` | 104.21.80.122, 172.67.181.12 |
| `know.mom-nower.com` | 86.106.87.134 |
| `stream.fif-lost.com` | 86.106.87.134 |
| `hyko.fif-lost.com` | 104.21.45.7, 172.67.207.68 |

Most resolve into Cloudflare ranges (`104.16.0.0/12`, `172.64.0.0/13`). Blocking
those addresses is not an option — they front millions of legitimate sites — so
detection and blocking must be done on the **domain**, not the IP.

**Legitimate services abused:**

```
nodejs.org          → 104.16.212.131, 104.16.213.131
registry.npmjs.org  → 104.16.7.34
```

**Initial site:**

```
quadcinema.com      → 104.196.13.170
```

![DNS responses — repeated No such name answers alongside resolving attacker domains](images/case-04/09-dns-responses.png)

*DNS responses — repeated No such name answers alongside resolving attacker domains*

### 4.9 Recover destinations from encrypted traffic

Almost all outbound traffic is TLS, so payload inspection is not possible. The
Server Name Indication extension is sent in the Client Hello in cleartext,
before encryption begins, and names the destination host.

```
tls.handshake.extensions_server_name
```

97 Client Hellos. `Server Name:` was added as a column
(right-click the field → Apply as Column).

This produced the ordering used for the timeline below, and exposed the beacons.

![SNI column — opscast3707.net and logincrypt8338.com beacons, plus nodejs.org and registry.npmjs.org](images/case-04/11-sni-c2-nodejs.png)

*SNI column — opscast3707.net and logincrypt8338.com beacons, plus nodejs.org and registry.npmjs.org*

### 4.10 Beacon analysis

Three domains are contacted on an exact fixed interval with a near-constant
Client Hello size:

| Domain | Interval | Client Hello size | First seen |
|---|---|---|---|
| `winrun2915.com` | 48 s | 500 bytes | 20:06:33 |
| `logincrypt8338.com` | 48 s | 504 bytes | 20:06:36 |
| `opscast3707.net` | 48 s | 501 bytes | 20:06:38 |

Sample intervals for `winrun2915.com`:

```
20:06:41 → 20:07:41 → 20:08:29 → 20:09:17 → 20:10:05 → 20:10:53
→ 20:11:41 → 20:12:29 → 20:13:17 → 20:14:05 → 20:14:53 → 20:15:41
→ 20:16:29 → 20:17:17 → 20:18:05 → 20:18:53
```

![winrun2915.com Client Hellos at a constant 48-second interval, 500 bytes each](images/case-04/10-sni-beacon-winrun.png)

*winrun2915.com Client Hellos at a constant 48-second interval, 500 bytes each*

Human-driven traffic is irregular in both timing and size. A constant period and
a constant payload length are machine-generated check-ins. Three channels
running in parallel is deliberate redundancy — blocking one leaves two working.

---

## 5. Timeline (UTC)

| Time | Frame | Event |
|---|---|---|
| 20:05:55.975 | 9 | TLS Client Hello to `quadcinema.com` (104.196.13.170) — user browses to the site |
| 20:05:56.374 | 53 | QUIC Initial to `aatthews.cfd` (172.67.205.86) — **0.4 s later** |
| 20:05:56.446 | 115 | `code.jquery.com` — normal page resource |
| 20:05:57.32 | 564 | `www.google-analytics.com` |
| 20:05:57.58 | 771 | `stats.g.doubleclick.net` |
| 20:05:57.58 | 784 | `www.googletagmanager.com` |
| 20:05:58.00 | 1271 | `analytics.google.com` |
| 20:05:59.77 | 2645 | `aatthews.cfd` again |
| | | *— 37 seconds with no new outbound connections —* |
| 20:06:33.131 | 3217 | `winrun2915.com` — first C2 contact |
| 20:06:36.166 | 5224 | `logincrypt8338.com` — second C2 |
| 20:06:38.553 | 5289 | `opscast3707.net` — third C2 |
| 20:06:40.33 | 9704 | Bulk inbound transfer begins from 172.67.180.55 (`opscast3707.net`) |
| 20:06:42.504 | 14229 | `www.xos-aploq.com` |
| 20:06:46.939 | 14279 | `jaw.xos-aploq.com` |
| 20:06:47.517 | 14305 | **`nodejs.org`** — Node.js runtime download |
| 20:06:48.18 | 17297 | Bulk inbound transfer from 104.16.212.131 (`nodejs.org`) |
| 20:06:52.739 | 62283 | `soft.xos-aploq.com` |
| 20:08:59.523 | 62913 | **`registry.npmjs.org`** — npm package retrieval begins |
| 20:09:00.x | 63559+ | ~15 further `registry.npmjs.org` connections in under a second |
| 20:06:33 → 20:26:41 | — | 48-second beaconing to all three C2 domains, continuous to end of capture |

### Reading the timeline

Two intervals carry the whole story.

**0.4 seconds** between `quadcinema.com` and `aatthews.cfd`. No person clicks a
link that fast. A script embedded in the page fetched it — `quadcinema.com` is a
legitimate site that has been compromised and injected with the KongTuke loader.

**37 seconds** of silence before the first C2 contact. The fake verification page
is on screen during this window. The user reads it, opens the Run dialog, pastes
the supplied command and presses Enter. Nothing crosses the network because the
action is entirely manual — which is exactly why email filtering, web proxies and
attachment sandboxing all see nothing worth blocking.

---

## 6. Evidence

| Item | Value |
|---|---|
| Capture file | `2026-09-11-traffic-analysis-exercise.pcap` |
| SHA-256 | *(run `sha256sum 2026-09-11-traffic-analysis-exercise.pcap` and paste)* |
| Size | 58,303,914 bytes |
| Packets | 73,779 |
| Stored at | `~/evidence/case-04/` (outside the repository) |

### Indicators of compromise

**Initial access**

```
quadcinema.com                  (compromised, legitimate site)
aatthews.cfd                    172.67.205.86, 104.21.22.148
```

**Command and control — active**

```
winrun2915.com                  104.21.91.138, 172.67.221.70
logincrypt8338.com              172.67.214.168, 104.21.42.254
opscast3707.net                 172.67.180.55, 104.21.43.143
www.xos-aploq.com               172.67.155.32, 104.21.34.58
soft.xos-aploq.com
jaw.xos-aploq.com
gets.bert-hits.com              172.67.220.220, 104.21.24.220
www.bert-hits.com
second.bert-hits.com            146.70.139.165
start.comonto-rsr.com           62.3.53.87
now.comonto-rsr.com
firt.comonto-rsr.com            104.21.80.122, 172.67.181.12
know.mom-nower.com              86.106.87.134
stream.fif-lost.com             86.106.87.134
hyko.fif-lost.com               104.21.45.7, 172.67.207.68
```

**Command and control — non-resolving (blocklist anyway)**

```
opsbox8097.com
hostjob3862.net
globalcert8618.net
```

**Legitimate infrastructure abused — do not block, monitor**

```
nodejs.org
registry.npmjs.org
```

Defanged for safe handling:
`winrun2915[.]com`, `logincrypt8338[.]com`, `opscast3707[.]net`, `aatthews[.]cfd`

---

## 7. ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1189 — Drive-by Compromise | `quadcinema.com` serving injected script from `aatthews.cfd` 0.4 s after page load |
| Execution | T1204.004 — User Execution: Malicious Copy and Paste | 37-second gap consistent with fake CAPTCHA / Run dialog |
| Execution | T1059.001 — Command and Scripting Interpreter: PowerShell | Standard ClickFix delivery mechanism (inferred — endpoint logs required to confirm) |
| Defense Evasion | T1127 — Trusted Developer Utilities Proxy Execution | Signed `node.exe` executes the malicious JavaScript |
| Command and Control | T1105 — Ingress Tool Transfer | 5.47 MB inbound from `nodejs.org` and `opscast3707.net`; npm packages |
| Command and Control | T1071.001 — Application Layer Protocol: Web Protocols | All C2 over TCP/443 |
| Command and Control | T1573 — Encrypted Channel | TLS 1.2 throughout |
| Command and Control | T1008 — Fallback Channels | Three parallel C2 domains plus three non-resolving reserves |
| Command and Control | T1568.002 — Dynamic Resolution: Domain Generation Algorithms | `word + 4 digits` naming across `opsbox8097`, `hostjob3862`, `globalcert8618`, `winrun2915`, `logincrypt8338`, `opscast3707` (suspected — pattern only) |

---

## 8. Impact

Confirmed from network evidence:

- A remote access capability is resident on DESKTOP-6T17ZFM and was still
  beaconing when the capture ended. The infection ran unchecked for the full
  21-minute window and almost certainly longer.
- Three C2 channels were live simultaneously.
- 5.47 MB was pulled down, including a complete JavaScript runtime and npm
  packages — the attacker can deliver arbitrary new capability at any time
  without writing a new executable to disk.

Cannot be confirmed from network evidence alone:

- Whether credentials, browser data or files were stolen. Outbound volumes are
  modest, but a Node.js RAT of this class typically receives its modules in
  memory and would exfiltrate over the same TLS channels, indistinguishable from
  the beacons at this level of visibility.
- Whether persistence was established. Reported variants write a Run key under
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
- Whether lateral movement occurred. Kerberos and SAMR activity to the DC looks
  like ordinary domain behaviour, but the same activity is what a post-exploitation
  tool would generate, and the pcap cannot distinguish the two.

Answering these requires endpoint telemetry, which this case does not have. That
limitation is itself a finding (§10).

---

## 9. Containment and remediation

**Immediate**

1. Isolate 10.9.11.135 from the network. Do not power it off — a memory capture
   is worth more than a clean shutdown, since the payload modules live in memory.
2. Disable `gmcdowell` and force a password reset on re-enable. Revoke Kerberos
   tickets.
3. Block all domains in §6 at the DNS resolver and web proxy. Block by domain,
   not IP — the Cloudflare addresses are shared with legitimate sites.

**Investigation**

4. Collect from the host: `HKCU\...\CurrentVersion\Run`, `%LOCALAPPDATA%` and
   `%APPDATA%` for a Node.js directory tree, PowerShell operational and script
   block logs, and the RunMRU registry key — which records what the user typed
   into the Run dialog and would confirm the ClickFix command directly.
5. Hunt the rest of the estate for the same domains and for any host contacting
   `nodejs.org` that has no business doing so.
6. Contact `quadcinema.com` — the site owner is also a victim and is likely
   unaware it is serving the loader.

**Recovery**

7. Rebuild the host. An in-memory, modular RAT with an unknown module history
   cannot be reliably cleaned.

---

## 10. Detection gap

Nothing in a standard perimeter stack would have stopped this. There was no
attachment, no exploit, no unsigned binary, and no plaintext traffic to inspect.
Four detections would have caught it, in rough order of value.

**1. NXDOMAIN volume per host**

The strongest and cheapest signal in the whole capture. One host issuing dozens
of queries to non-resolving external domains in twenty minutes has no legitimate
explanation. Requires DNS logs only.

```
Alert when: distinct NXDOMAIN responses to external domains
            for a single source host > 10 in 15 minutes
```

**2. Node.js on a host that has no reason to run it**

`node.exe` is signed and trusted, so allow-listing will not flag it. But a
finance or sales workstation downloading a JavaScript runtime and fetching npm
packages is anomalous on its face. Two complementary rules:

```
Network:  connection to nodejs.org or registry.npmjs.org
          from a host outside the developer asset group
Endpoint: process node.exe, or conhost.exe with --headless,
          where parent is not a known development tool
```

**3. Fixed-interval TLS beaconing**

Periodicity survives encryption. Grouping Client Hellos by SNI and measuring the
standard deviation of the interval separates automation from human browsing
without decrypting anything.

```
Alert when: >10 connections to the same SNI from one host
            with interval standard deviation < 2 seconds
```

**4. Newly registered domains and low-reputation TLDs**

Every C2 domain here was recently registered, and `aatthews.cfd` sits on a TLD
with almost no legitimate corporate use. A domain-age enrichment on first-contact
events would have raised `aatthews.cfd` at 20:05:56 — the first second of the
intrusion.

**Not a technical control, but the highest-leverage one:** ClickFix defeats
technology by making the user the execution step. Users should be taught, plainly,
that no legitimate website ever asks them to press Windows+R and paste a command.
A Group Policy restriction on the Run dialog for non-technical staff closes the
path outright.

---

## 11. Lessons learned

**Protocol Hierarchy is the first filter, and it chooses the next one.**
Case 03's anomaly was HTTP POST volume, so the investigation filtered on POSTs.
Here it was `Data`, so the investigation filtered on `data`. Reaching for the
previous case's filter out of habit would have found nothing. The right sequence
is: look at the hierarchy, find the row where % packets and % bytes disagree,
filter *that*.

**DHCP is not guaranteed.** Every previous case started with `dhcp` and it always
worked. Here it returned zero and the lack of a fallback plan cost time. The
ladder is now written down in `lab/wireshark-filters.md`: `dhcp` →
`kerberos.CNameString` → `nbns` → `browser`. Worth noting that the Protocol
Hierarchy already showed no DHCP row — checking it would have saved the dead end.

**Kerberos carries more than the username.** The AS-REQ `addresses` field holds
the client's NetBIOS name. In Case 01 the hostname came from DHCP Option 12 and
in Case 03 from SAMR; this is a third independent source, and the only one
available when there is no DHCP and no machine-account ticket.

**SNI is how you work in an encrypted capture.** 76% of the bytes here were TLS
and none of it could be read, yet the full infection chain was reconstructed from
Client Hello field contents and timestamps alone. Applying `Server Name` as a
column turns an opaque capture into a readable sequence of destinations.

**Gaps in a timeline are evidence.** The 37 seconds of silence is the single most
informative interval in the capture — it is the user reading the lure. An empty
stretch between two events says something happened off-network, and in
social-engineering cases that is where the attack actually succeeds.

**Signed and legitimate is not the same as safe.** The payload here is Node.js,
downloaded from `nodejs.org` over TLS. Every static control in the path says
"fine". Detection had to come from context — *this host*, running *this tool*, at
*this time* — not from the artefact itself.

**Sorting the packet list reorders it.** Clicking the Info column header to group
by operation is useful, but the packet numbers no longer run in sequence and a
timeline built from that view will be wrong. Click `No.` to restore order before
recording times.

**Open item:** Case 01's full-name question was left unanswered. The SAMR
technique used in Case 03 and again here is very likely to resolve it — that
capture should be revisited.
