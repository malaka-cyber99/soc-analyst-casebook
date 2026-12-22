# Case 01 — NetSupport Manager RAT beaconing from DESKTOP-TEYQ2NR

| | |
| --- | --- |
| **Case ID** | 01 |
| **Date analysed** | 2026-12-20 |
| **Evidence source** | pcap (4h 21m, 15,512 packets) |
| **Severity** | High |
| **Verdict** | True positive |
| **Status** | Closed, with two open questions |

## 1. Summary

A Windows workstation on the EASYAS123 domain, `DESKTOP-TEYQ2NR` (10.2.28.88), used by the account
`brolf`, is running NetSupport Manager RAT and beaconing to an external command-and-control server
at 45.131.214.85 every 60 seconds. The RAT identifies itself openly in its HTTP User-Agent, and the
server answers as a NetSupport Gateway, so the SIEM signature hits are confirmed as a true positive
rather than a legitimate remote-support session. Command traffic runs as plain HTTP over TCP 443 —
the port of HTTPS without the encryption — which is how it passed as normal outbound web traffic.
The host should be isolated and the account's credentials reset. How the RAT arrived is not
answerable from this capture, which begins at the moment of the first alert.

## 2. Alert

SIEM signature hits for NetSupport Manager RAT, from the internal network to 45.131.214.85 over TCP
port 443, first seen 2026-02-28 at 19:55 UTC. The alerting internal IP was not carried in the alert,
so the capture was pulled from the monitored segment to identify the host.

| Capture property | Value |
| --- | --- |
| File | 2026-02-28-traffic-analysis-exercise.pcap |
| SHA256 | 3dc470f5490ec15b4024c513e87c67e0b17caeae2a2ce3d83541be24ef407e61 |
| First packet | 2026-02-28 19:55:06 UTC |
| Last packet | 2026-03-01 00:16:35 UTC |
| Duration | 4h 21m 29s |
| Packets | 15,512 |

The capture starts within one second of the alert time. Nothing before the alert is available.

> Note on time: `capinfos` prints packet times in the analyst's local timezone (+05:30 here). All
> times in this report are UTC, to match the alert.

## 3. Triage decision

**Verdict: true positive. Severity: high.**

NetSupport Manager is legitimate remote-support software, so its presence alone is not proof of
compromise — a false positive would look like a managed workstation talking to the organisation's
own support infrastructure, on a known server, during a support ticket. None of that holds here:

- The destination is an external address with no relationship to this environment
- The URI requested is `/fakeurl.htm`, which no support product would ship
- Traffic runs as cleartext HTTP on port 443, a deliberate attempt to look like HTTPS to a firewall
- The client polls on a fixed 60-second cycle, which is automated check-in, not a human session

Severity is high because a RAT gives interactive control of the host under a domain user's context.

## 4. Investigation

### Step 1 — Identify the host talking to the C2

**Filter:**
```
ip.addr == 45.131.214.85
```

550 of 15,512 packets (3.5%). Only one internal address appears: **10.2.28.88**. All traffic is
between that host and the C2 on TCP 443.

### Step 2 — MAC address of that host

Frame 2569, where 10.2.28.88 is the source, Ethernet II layer:

```
Source:      Intel_b2:4d:ad (00:19:d1:b2:4d:ad)
Destination: Cisco_41:ae:25 (00:05:00:41:ae:25)
```

The destination MAC is the LAN gateway (10.2.28.1), not the C2 — the C2 is off-segment. Only the
source MAC belongs to the infected host.

### Step 3 — Host name

**Filter:**
```
dhcp
```

Four DHCP packets. The client's DHCP Request (frame 103, source 0.0.0.0) carries the name; the
server's ACK does not.

```
Option: (12) Host Name — Host Name: DESKTOP-TEYQ2NR
Option: (50) Requested IP Address — 10.2.28.88
Client MAC address: Intel_b2:4d:ad (00:19:d1:b2:4d:ad)
```

Three independent artefacts — IP, MAC and host name — agree in one packet.

### Step 4 — User account

**Filter:**
```
kerberos.CNameString
```

Nine Kerberos packets between 10.2.28.88 and the domain controller 10.2.28.2. Frame 243, an AS-REQ:

```
as-req → req-body → cname → cname-string: brolf
realm: EASYAS123
```

Machine accounts end in `$`; this one does not, so `brolf` is a user account, not the computer
account.

### Step 5 — What the RAT is sending (Follow HTTP Stream, tcp.stream 40)

**Filter:**
```
ip.addr == 45.131.214.85 and http
```

Client request:
```
POST http://45.131.214.85/fakeurl.htm HTTP/1.1
User-Agent: NetSupport Manager/1.3
Content-Type: application/x-www-form-urlencoded
Host: 45.131.214.85
Connection: Keep-Alive

CMD=POLL
INFO=1
ACK=1
```

Server response:
```
HTTP/1.1 200 OK
Server: NetSupport Gateway/1.92 (Windows NT)

CMD=ENCD
ES=1
DATA=<obfuscated binary>
```

Both sides name the product. The channel is plain HTTP — Wireshark dissects it without any TLS
handshake — but the payloads under `DATA=` are encoded, so the content of the commands is not
readable from the capture.

### Step 6 — Beacon interval

POST requests to the C2, times relative to capture start (19:55:06 UTC):

| Frame | Relative time | UTC |
| --- | --- | --- |
| 2638 | 45.0s | 19:55:51 |
| 3807 | 105.9s | 19:56:52 |
| 4093 | 166.0s | 19:57:52 |
| 4134 | 226.1s | 19:58:52 |

A 60-second cycle with about a second of drift. Machine-driven, and stable enough to be the basis of
a detection rule.

### Step 7 — Attempts to recover the user's full name

Four avenues, none of which produced it:

| Avenue | Filter | Result |
| --- | --- | --- |
| LDAP directory data | `ldap` | 519 packets, every one `SASL GSS-API Privacy: payload` — encrypted under Kerberos |
| User's own web browsing | `http.request`, Statistics → HTTP → Requests | Only Microsoft background traffic: msftconnecttest.com, ctldl.windowsupdate.com, ocsp.digicert.com, edge.microsoft.com, msedge.b.tlu.dl.delivery.mp.microsoft.com. No user-driven browsing in the capture window |
| C2 payloads | Follow HTTP Stream | `DATA=` values are encoded |
| Raw strings in the capture | `strings file.pcap \| grep -i rolf` | Only `brolf` and `EASYAS123.TECHbrolf` |

Recorded as an open question rather than guessed at.

## 5. Timeline

All times UTC.

| Time | Event | Evidence |
| --- | --- | --- |
| 19:55:06 | Capture begins | capinfos |
| 19:55:22 | `brolf` authenticates to the domain controller via Kerberos | frame 243, AS-REQ |
| 19:55:51 | First C2 POST to 45.131.214.85/fakeurl.htm | frame 2638 |
| 19:56:52 | Second POST — 60s after the first | frame 3807 |
| 19:57:52 | Third POST | frame 4093 |
| 19:58:52 | Fourth POST | frame 4134 |
| 00:16:35 (1 Mar) | Capture ends; beaconing still running | capinfos, last C2 packets |

Beaconing continues for the full 4h 21m of the capture. It did not stop on its own.

## 6. Evidence

| Type | Value | Source |
| --- | --- | --- |
| Host IP | 10.2.28.88 | `ip.addr == 45.131.214.85` |
| MAC | 00:19:d1:b2:4d:ad (Intel) | Ethernet II, frame 2569 |
| Host name | DESKTOP-TEYQ2NR | DHCP Option 12, frame 103 |
| User account | brolf | kerberos cname-string, frame 243 |
| Domain | easyas123.tech / EASYAS123 | Kerberos realm |
| C2 IP and port | 45.131.214.85:443 | all C2 frames |
| C2 URI | /fakeurl.htm | HTTP POST |
| Client User-Agent | NetSupport Manager/1.3 | HTTP request header |
| Server banner | NetSupport Gateway/1.92 (Windows NT) | HTTP response header |
| Protocol commands | CMD=POLL, INFO=1, ACK=1, CMD=ENCD, ES=1, DATA= | HTTP bodies |
| Beacon interval | 60 seconds | frames 2638, 3807, 4093, 4134 |

Saved artefact: `c2-stream.txt` (full Follow HTTP Stream output). The pcap itself is kept outside
the repository.

## 7. ATT&CK mapping

| Tactic | Technique | ID | Evidence |
| --- | --- | --- | --- |
| Command and Control | Remote Access Software | T1219 | NetSupport Manager client and Gateway banners |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | HTTP POST check-ins |
| Command and Control | Non-Standard Port | T1571 | Plain HTTP carried on TCP 443 |
| Command and Control | Data Obfuscation | T1001 | Encoded `DATA=` payloads inside cleartext HTTP |

## 8. Impact

What the evidence supports:

- A RAT is installed and running on DESKTOP-TEYQ2NR and has been in contact with an attacker-controlled
  server for at least 4h 21m
- The RAT runs while `brolf` is logged in, so an operator has interactive access at that user's
  privilege level
- The channel is two-way: the server returns `CMD=ENCD` payloads, so commands are being issued, not
  just check-ins collected

What the evidence does not support, and should not be claimed:

- **Initial access is unknown.** The capture begins at the alert, so whatever delivered the RAT
  happened earlier and is not in this evidence
- **No lateral movement is visible**, but only this host's traffic was captured — absence here is not
  absence on the network
- **Whether data was taken cannot be determined**, because the command payloads are encoded

## 9. Containment and remediation

| Action | Why | Priority |
| --- | --- | --- |
| Isolate 10.2.28.88 from the network | Live attacker access | Immediate |
| Block 45.131.214.85 at the perimeter and log hits | Stops the channel; hits from other hosts reveal more victims | Immediate |
| Reset credentials for `brolf`, invalidate Kerberos tickets | Session ran at this user's privilege | Immediate |
| Take a memory and disk image before reboot | Initial access and any payloads are only recoverable from the host | Immediate |
| Hunt the estate for the User-Agent, the C2 address, and NetSupport binaries | Find other infected hosts | Short term |
| Review what `brolf` had access to | Scope the possible data exposure | Short term |
| Alert on plain HTTP over port 443 estate-wide | Closes the evasion, not just this sample | Follow-up |

## 10. Detection gap

**What fired:** a signature for NetSupport Manager RAT traffic. It worked — the host was found.

**What is fragile about it:** the detection depends on the product's own User-Agent string. One line
changed in the RAT's configuration and the signature is silent, while the behaviour — cleartext HTTP
on 443, fixed-interval POSTs to a bare IP address — stays the same.

**Rules worth adding**, both behavioural rather than string-based:

1. HTTP requests parsed on TCP 443 (protocol on a non-matching port)
2. HTTP requests whose `Host` header is a bare IP address rather than a domain name

`sigma-rules/http-on-443-no-tls.yml` — to be written and tested against this pcap.

## 11. Lessons learned

- `capinfos` reports local time while the alert was in UTC. Setting Wireshark to UTC first (View →
  Time Display Format) avoided a timeline that would have been 5h 30m wrong.
- The DHCP ACK and the DHCP Request are not interchangeable: Option 12 is in the client's Request.
  "Server host name not given" in the ACK is about the server, and reading it as the client's name
  would have been an error.
- Encryption cuts both ways. The malware's channel was readable because it was plain HTTP; the
  legitimate LDAP traffic that would have answered the last question was not, because it was properly
  protected with GSS-API.
- Four dead ends are part of the record. An investigation that only lists what was found hides how
  much of the ground was actually covered.

**Open questions**

1. The full name of the user behind `brolf` — not recoverable from this capture.
2. How the RAT reached the host — the capture starts after the infection.

*Published exercise answers were not consulted before this report was written.*
