# Case 05 — NetSupport RAT, second victim: same tooling, new infrastructure

| | |
|---|---|
| **Case ID** | 05 |
| **Analyst** | Malaka |
| **Date of analysis** | 2027-01-02 |
| **Incident date** | 2026-11-10 |
| **Capture window (UTC)** | 2026-11-10 18:19:52 → 20:24:53 (2h 05m 01s) |
| **Affected host** | 10.11.10.147 / DESKTOP-5OMVI3L |
| **Affected user** | THELUCKYTURKEY\edward.winslow |
| **Classification** | True positive — confirmed RAT infection |
| **Severity** | High |
| **Status** | Closed — host rebuild recommended |
| **Related case** | [Case 01](case-01-netsupport-rat.md) — same malware family, different victim and infrastructure |
| **Source** | malware-traffic-analysis.net, 2026-11-10 ("The Lucky Turkey") |

---

## 1. Summary

A perimeter alert flagged NetSupport RAT traffic to 93.152.209.36:443 from a
workstation on the THELUCKYTURKEY domain. The capture confirms it.

At 18:22:00 UTC the host pulled a 6 MB file over plain HTTP from 96.62.224.200.
Seven seconds later, at 18:22:07, it opened a connection to 93.152.209.36 on port
443 and began beaconing on a fixed 60-second cycle that continued unbroken for the
remaining two hours of the capture.

The channel uses TCP/443 — the HTTPS port — but carries no TLS. The request
headers, the URI and the command verbs are all plaintext. Choosing 443 is not
about encryption; it is about passing a firewall that treats 443 as ordinary
outbound web traffic.

**The operator tooling is identical to [Case 01](case-01-netsupport-rat.md).**
Same URI, same User-Agent, same server banner, same command verbs, same 60-second
interval. Only the C2 address and the victim differ. That single observation is
the most useful finding in this case and is what the detection rule should key on
(§10).

---

## 2. Alert

> **NetSupport RAT — outbound C2**
> Host on 10.11.10.0/24 communicating with 93.152.209.36:443. Signature matched
> NetSupport Manager remote-control traffic.

---

## 3. Triage decision

Escalated. The alert names a specific RAT and a specific destination, both of
which are checkable in the capture. Verification took one filter.

---

## 4. Investigation

### 4.1 Establish capture scope

`Statistics → Capture File Properties`, with `View → Time Display Format → UTC`
set first. The properties dialog reports local time (UTC+05:30 here), so the
displayed 2026-11-10 23:49 and 2026-11-11 01:54 convert to the UTC window below —
note that the local end time falls on the following day.

| | |
|---|---|
| First packet | 2026-11-10 18:19:52 UTC |
| Last packet | 2026-11-10 20:24:53 UTC |
| Elapsed | 2h 05m 01s |
| Packets | 30,182 |

![Capture File Properties — 30,182 packets over two hours](images/case-05/01-capture-properties.png)

*Capture File Properties — 30,182 packets over two hours*

### 4.2 Find the anomaly

`Statistics → Protocol Hierarchy`, comparing **% Packets** against **% Bytes**.

| Protocol | % Packets | % Bytes | Bytes |
|---|---|---|---|
| TLS | 13.6 | 70.9 | 21,681,256 |
| **MP4 / ISOBMFF file format** | **0.0** | **19.8** | **6,045,311** |
| HTML Form URL Encoded | 0.4 | 0.0 | 4,972 |
| Data | 2.1 | 1.8 | 551,973 |

Two rows stand out, for opposite reasons.

**MP4 / ISOBMFF — one packet, 6 MB, a fifth of the capture.** The single-packet
count is a display artefact: Wireshark attributes a reassembled HTTP response to
its final packet. The substance is that 6 MB arrived in one transfer and was
identified as a media container.

**HTML Form URL Encoded — 127 packets.** Tiny in bytes, but form-encoded POSTs
repeated over a hundred times is not how a browser behaves. In Case 01 the
NetSupport C2 used exactly this encoding.

Both sit under Hypertext Transfer Protocol in the tree, so both are readable.

![Protocol Hierarchy — MP4/ISOBMFF carries 19.8% of bytes; 127 form-encoded POSTs](images/case-05/02-protocol-hierarchy.png)

*Protocol Hierarchy — MP4/ISOBMFF carries 19.8% of bytes; 127 form-encoded POSTs*

### 4.3 Read the HTTP traffic

```
http
```

155 packets, 0.5% of the capture — and every answer in this case is inside them.
The other 99.5% is TLS that cannot be read.

Every request originates from **10.11.10.147**, the only RFC 1918 address in the
capture and the only host present in every conversation. The external addresses
each appear in one conversation apiece.

| Time (UTC) | Peer | Note |
|---|---|---|
| 18:19:55 | 23.53.127.137 | Akamai — ordinary background traffic |
| 18:20:27 | 150.171.30.11 | HTTP/JSON, Microsoft |
| 18:21:49 | 96.62.224.200 | first contact with the delivery host |
| 18:22:00 | 96.62.224.200 | **6 MB transfer** |
| 18:22:07 | 93.152.209.36 | **C2 begins** |

![HTTP filter — all requests originate from 10.11.10.147](images/case-05/03-http-filter.png)

*HTTP filter — all requests originate from 10.11.10.147*

### 4.4 Identify the host

```
dhcp
```

Four packets — a complete DHCP exchange. The Request carries three of the five
answers in one place:

```
Client MAC address: Intel_e5:17:43 (00:12:f0:e5:17:43)
Option (50) Requested IP Address: 10.11.10.147
Option (54) DHCP Server Identifier: 10.11.10.10
Option (12) Host Name: DESKTOP-5OMVI3L
```

Option 50 is what ties this lease to the host under investigation; without
checking it, any of the four DHCP packets could belong to a different machine.

![DHCP Request — MAC, requested IP and host name in a single packet](images/case-05/04-dhcp-request.png)

*DHCP Request — MAC, requested IP and host name in a single packet*

### 4.5 Identify the user

```
kerberos.CNameString
```

32 packets, carrying two distinct principals:

| CNameString | What it is |
|---|---|
| `DESKTOP-5OMVI3L$` | machine account — the trailing `$` marks it |
| `edward.winslow` | user account |
| realm | `THELUCKYTURKEY` |

The machine account independently confirms the host name already read from DHCP
Option 12. Two sources agreeing is worth more than one.

![Kerberos — machine account DESKTOP-5OMVI3L$ and user edward.winslow](images/case-05/05-kerberos-cname.png)

*Kerberos — machine account DESKTOP-5OMVI3L$ and user edward.winslow*

### 4.6 Establish when the C2 started

```
ip.addr == 93.152.209.36
```

256 packets. The first is frame 24672:

```
Frame 24672   2026-11-10 18:22:07.509531
10.11.10.147 → 93.152.209.36
TCP  Src Port: 51487, Dst Port: 443, Seq: 0
```

`Seq: 0` with no payload is the SYN — the moment the connection is opened. The
first POST follows 219 ms later at 18:22:07.728. **18:22:07 is the start time**;
taking the first HTTP packet instead would have been slightly late and would have
missed that the handshake is what the firewall actually saw first.

Destination port 443 matches the alert. Wireshark nonetheless dissects the stream
as HTTP, not TLS — see §4.8.

![First contact — TCP SYN to 93.152.209.36:443 at 18:22:07.509 UTC](images/case-05/06-c2-first-contact.png)

*First contact — TCP SYN to 93.152.209.36:443 at 18:22:07.509 UTC*

### 4.7 Beacon analysis

POSTs to 93.152.209.36, each 286 bytes:

```
18:22:07  →  18:23:08  →  18:24:08  →  18:25:08  →  18:26:08
          →  18:27:08  →  18:28:08  →  18:29:08  →  …
```

**60 seconds apart, constant size**, continuing to the end of the capture. Case 01
beaconed on the same 60-second cycle.

### 4.8 Read the C2 protocol

Right-click an HTTP packet → `Follow → HTTP Stream` (tcp.stream eq 132).

```
POST http://93.152.209.36/fakeurl.htm HTTP/1.1
User-Agent: NetSupport Manager/1.3
Content-Type: application/x-www-form-urlencoded
Content-Length: 22
Host: 93.152.209.36
Connection: Keep-Alive

CMD=POLL
INFO=1
ACK=1

HTTP/1.1 200 OK
Server: NetSupport Gateway/1.92 (Windows NT)
Content-Type: application/x-www-form-urlencoded
Content-Length: 69
Connection: Keep-Alive

CMD=ENCD
ES=1
DATA=.g+$.{.. \....W..[R..7).^\..d8.=M`s.........M.6..
```

The exchange is a poll-and-respond loop. The client sends `CMD=POLL` every 60
seconds; the server answers `CMD=ENCD` with an encoded `DATA` blob. The payload
bodies are obfuscated and cannot be read, but **the envelope is entirely
plaintext** — URI, User-Agent, server banner and command verbs are all in clear.

That is the whole detection opportunity. A RAT that chose real TLS would give up
none of this.

![NetSupport C2 — CMD=POLL / CMD=ENCD over plaintext HTTP on port 443](images/case-05/07-netsupport-c2-stream.png)

*NetSupport C2 — CMD=POLL / CMD=ENCD over plaintext HTTP on port 443*

### 4.9 Comparison with Case 01

| | Case 01 (2026-02-28) | Case 05 (2026-11-10) |
|---|---|---|
| URI | `/fakeurl.htm` | `/fakeurl.htm` |
| User-Agent | `NetSupport Manager/1.3` | `NetSupport Manager/1.3` |
| Server banner | `NetSupport Gateway/1.92 (Windows NT)` | `NetSupport Gateway/1.92 (Windows NT)` |
| Commands | `CMD=POLL` / `CMD=ENCD` | `CMD=POLL` / `CMD=ENCD` |
| Port | 443, plaintext HTTP | 443, plaintext HTTP |
| Beacon interval | 60 s | 60 s |
| C2 address | 45.131.214.85 | 93.152.209.36 |
| Victim | DESKTOP-TEYQ2NR / brolf / EASYAS123 | DESKTOP-5OMVI3L / edward.winslow / THELUCKYTURKEY |
| Capture length | 4h 21m | 2h 05m |

Eight and a half months apart, two unrelated organisations, **identical tooling**.
Only the address and the victim changed.

An indicator list built from Case 01 would have caught nothing here: 45.131.214.85
never appears. A rule written against the tooling catches both, and will catch the
third.

---

## 5. Timeline (UTC)

| Time | Frame | Event |
|---|---|---|
| 18:19:52 | 1 | Capture begins |
| 18:19:55 | 58 | HTTP to 23.53.127.137 (Akamai) — normal background |
| 18:20:27 | 1393 | HTTP/JSON to 150.171.30.11 (Microsoft) — normal |
| 18:21:49 | 11078 | First HTTP request to 96.62.224.200 |
| 18:21:50 | 11092 | Response from 96.62.224.200 |
| **18:22:00** | 24634 | **6,045,311-byte transfer from 96.62.224.200**, dissected as MP4/ISOBMFF |
| **18:22:07.509** | 24672 | **TCP SYN to 93.152.209.36:443 — C2 established** |
| 18:22:07.728 | 24675 | First `CMD=POLL` |
| 18:22:07.906 | 24677 | First `CMD=ENCD` response |
| 18:23:08 → 20:24 | — | 60-second beacon, unbroken to end of capture |
| 20:24:53 | 30182 | Capture ends — infection still active |

### Reading the timeline

**Seven seconds** separate the 6 MB download from the first C2 packet. Over a
two-hour capture, two unrelated events landing that close together is not a
coincidence worth betting on: the file is almost certainly the RAT, and the
sequence is download → execute → call home. The execution step itself leaves no
network trace, which is why the gap is empty.

The beacon never stops. The host was still compromised when capture ended, so the
two-hour figure is a floor on dwell time, not a measurement of it.

---

## 6. Evidence

| Item | Value |
|---|---|
| Capture file | `2026-11-10-traffic-analysis-exercise.pcap` |
| SHA-256 | `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` |
| SHA-1 | `d977163631353fada890bc40d07cb5bfda9ad7f4` |
| Size | ~31 MB |
| Packets | 30,182 |
| Stored at | `~/evidence/case-05/` (outside the repository) |

### Host

```
IP         10.11.10.147
MAC        00:12:f0:e5:17:43   (Intel)
Host name  DESKTOP-5OMVI3L
User       edward.winslow
Domain     THELUCKYTURKEY / theluckyturkey.com
DC         10.11.10.10  (LUCKYTURKEY-DC, also the DHCP server)
Gateway    10.11.10.1   (MAC Cisco_c4:58:2d)
```

### Indicators of compromise

```
93.152.209[.]36:443        NetSupport RAT C2
96.62.224[.]200            delivery host, 6 MB transfer
hxxp://93.152.209[.]36/fakeurl.htm
```

### Host-independent signatures

These are the durable ones — they do not change when the operator rotates
infrastructure:

```
URI            /fakeurl.htm
User-Agent     NetSupport Manager/1.3
Server         NetSupport Gateway/1.92 (Windows NT)
Body verbs     CMD=POLL, CMD=ENCD, ES=1, INFO=1, ACK=1
Pattern        fixed 60-second POST interval, constant 286-byte request
```

---

## 7. ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Command and Control | T1219 — Remote Access Software | NetSupport Manager used as a RAT |
| Command and Control | T1071.001 — Application Layer Protocol: Web Protocols | HTTP POST C2 |
| Command and Control | T1571 — Non-Standard Port | plaintext HTTP over TCP/443 |
| Command and Control | T1105 — Ingress Tool Transfer | 6 MB transfer from 96.62.224.200 |
| Command and Control | T1001 — Data Obfuscation | `CMD=ENCD` with encoded `DATA` bodies |
| Defense Evasion | T1036.008 — Masquerade File Type | the delivered file is dissected as a media container — **suspected, see §8** |

---

## 8. Impact

Confirmed:

- A remote access tool is installed on DESKTOP-5OMVI3L and was still beaconing
  when the capture ended. NetSupport Manager is legitimate commercial
  remote-control software; in an operator's hands it provides full interactive
  control — screen, keyboard, file transfer, command execution.
- The channel ran for the full two hours observed, and there is no evidence it
  started or stopped within the capture window.
- 6 MB was delivered to the host immediately beforehand.

Not confirmed from network evidence:

- **What the 6 MB file actually is.** Wireshark dissects it as MP4/ISOBMFF, but
  that identification comes from the content's own header bytes, which an attacker
  controls. The timing makes it a strong candidate for the RAT package, and a
  media container is a plausible disguise — but the file was not exported and
  hashed, so this remains inference. Closing it is one dialog:
  `File → Export Objects → HTTP`, then hash the 6 MB entry and check the hash
  against VirusTotal. **Open item.**
- Whether data was taken. `CMD=ENCD` bodies are obfuscated; outbound volume is
  small, but a RAT exfiltrates over the same channel and this capture cannot
  separate the two.
- Whether the operator moved laterally. Kerberos and SMB activity to the DC looks
  like ordinary domain behaviour, and the pcap cannot distinguish routine traffic
  from an operator using the session.

---

## 9. Containment and remediation

**Immediate**

1. Isolate 10.11.10.147. Do not power it off — capture memory first; an
   interactive RAT session leaves most of its state in RAM.
2. Disable `edward.winslow`, force a password reset, revoke Kerberos tickets.
3. Block 93.152.209.36 and 96.62.224.200 at the perimeter.

**Investigation**

4. On the host: look for the NetSupport client installation (`client32.exe`,
   `client32.ini` — the .ini holds the configured gateway address), Run-key
   persistence, and scheduled tasks.
5. Export the 6 MB object, hash it, submit the **hash** to VirusTotal — not the
   file. Uploading a sample publishes it, and an operator watching VirusTotal for
   their own payload learns they have been found.
6. Sweep the estate for the host-independent signatures in §6. Those, not the IP,
   are what will find a second victim.

**Recovery**

7. Rebuild. An interactive RAT with two hours of unobserved access cannot be
   cleaned with confidence.

---

## 10. Detection gap

The alert fired, so detection was not absent here. The gap is in **what it keyed
on**.

An IP-based rule is spent the moment the operator registers a new address. Case 01
and Case 05 prove that happened: 45.131.214.85 appears nowhere in this capture.

Four rules, in descending order of durability.

**1. NetSupport C2 request signature**

The strongest available, and it would have caught both cases:

```
Alert when: HTTP POST
            AND uri contains "/fakeurl.htm"
            AND User-Agent contains "NetSupport Manager"
```

Either condition alone is nearly sufficient; together, false positives are
implausible on a network that does not license NetSupport.

**2. NetSupport Gateway server banner**

Catches the response side, and survives a change of URI on the client:

```
Alert when: HTTP response header Server contains "NetSupport Gateway"
```

**3. Plaintext HTTP on port 443**

Broader, and catches families other than this one:

```
Alert when: destination port 443
            AND dissected protocol is HTTP (no TLS handshake on the stream)
```

A legitimate service does not answer HTTPS requests in cleartext. This is the rule
that would catch the next RAT to try the same trick under a different name.

**4. Fixed-interval beaconing**

60 seconds, constant request size, for two hours. Not expressible in Sigma —
interval variance is a statistical property, not a field match — so this belongs
in Zeek, RITA, or a scheduled SIEM query. Recorded here rather than forced into a
rule that would not work. See `sigma-rules/README.md`.

**Why the licensing check matters.** NetSupport Manager is legitimate software
that some organisations genuinely deploy. Before enabling rules 1 and 2, confirm
whether it is licensed in the environment. If it is, scope the rules to exclude
the known management servers rather than dropping them — an attacker using the
same tool as IT is precisely the case these rules exist for.

---

## 11. Lessons learned

**The same family comes back.** This is the second NetSupport case in the
casebook. Everything that made Case 01 identifiable was reusable here, and the
investigation took a fraction of the time because the pattern was already known.
Reading a past case before starting a new one is worth the ten minutes.

**Indicators expire; tooling does not.** Case 01 produced a C2 IP and a set of
protocol signatures. Eight months later the IP is worthless and every signature
still matches. When a case yields both, the signatures are the part worth writing
a rule against.

**The SYN is the start time, not the first request.** 219 ms separates the
handshake from the first POST here. Trivial in this case; not trivial when the
question is which of two events came first, or when a report has to state when a
host was first seen talking to a hostile address.

**Port and protocol are independent.** Port 443 means a firewall will probably let
it through. It does not mean TLS. Wireshark dissecting 443 traffic as HTTP is
itself the finding, and it is what made this capture readable.

**Gaps in a timeline carry information.** Seven seconds between download and
beacon says the file was executed, even though execution leaves no packet. Case 04
had the same shape at a different scale — 37 seconds of silence while a user read
a fake CAPTCHA.

**An object should be exported while the capture is open.** The 6 MB file is the
one loose end in this report, and closing it would have taken one dialog at the
time. Noted as an open item in §8 rather than quietly omitted.

**Answers read after writing.** The exercise publishes answers; they were not
opened until this report was complete. Any miss gets recorded here.
