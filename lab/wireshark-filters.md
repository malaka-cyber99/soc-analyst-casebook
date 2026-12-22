# Wireshark display filters for infection traffic

Working reference, grown one case at a time. Each entry says what the filter is *for* — the filter
is easy to look up, knowing when to reach for it is the part worth keeping.

Wireshark 3.x renamed some protocols: use `dhcp` on modern builds, `bootp` on old ones; `tls` on
modern builds, `ssl` on old ones.

Before anything else: **View → Time Display Format → UTC Date and Time of Day**, so packet times
line up with alert times.

## First look — orient before filtering

| Filter / menu | What it answers |
| --- | --- |
| Statistics → Capture File Properties | Capture start/end time, duration, packet count |
| Statistics → Protocol Hierarchy | What protocols exist at all — spot the odd one |
| Statistics → Conversations → IPv4 | Who talked to whom, how much, for how long |
| Statistics → Endpoints → IPv4 | Every host in the capture, internal and external |
| `ip.addr == 10.2.28.0/24` | Limit to the internal LAN segment |

## Finding the host and the user

| Filter | What it answers |
| --- | --- |
| `dhcp` | DHCP Request → **Option 12** gives the client host name |
| `nbns` | NetBIOS name registration — host name when there is no DHCP |
| `kerberos.CNameString` | Account names seen authenticating |
| `kerberos.CNameString and !(kerberos.CNameString contains "$")` | User accounts only (`$` marks machine accounts) |
| `ldap` | Directory lookups — `displayName`, `cn` give the user's full name |
| `smb2.cmd == 1` | SMB2 Session Setup — account and host in the same place |
| `arp` | Map an IP to its MAC when the host is on the local segment |
| `browser` | Workstation announcements — host names and roles |

Reading a MAC address: take it from a frame where the internal host is the **source**. A frame
coming from outside carries the gateway's MAC, not the host's.

## HTTP

| Filter | What it answers |
| --- | --- |
| `http.request` | Every outbound request — the fastest overview of web activity |
| `http.request.method == "POST"` | Data going out: exfiltration, C2 check-ins, credential posts |
| `http.response.code >= 400` | Failed retrievals — dead C2, removed payload |
| `http.content_type contains "application"` | Binary downloads rather than pages |
| `http.user_agent` | Odd or missing user agents — malware rarely imitates a browser well |
| `http.host contains "<string>"` | Hunt a specific domain fragment |
| `http.request.uri contains ".exe" or http.request.uri contains ".dll"` | Direct payload retrieval |

## DNS

| Filter | What it answers |
| --- | --- |
| `dns` | Every lookup — read this before the TCP traffic, it shows intent |
| `dns.flags.response == 0` | Queries only, no answers cluttering the view |
| `dns.qry.name contains "<string>"` | Lookups for a suspect domain |
| `dns.flags.rcode != 0` | Failed lookups — DGA or dead infrastructure |
| `dns.qry.type == 16` | TXT records — a common tunnelling and C2 carrier |
| `dns.count.answers > 5` | Fast-flux style answers |

## TLS

Most C2 is encrypted now, so the handshake is where the evidence is.

| Filter | What it answers |
| --- | --- |
| `tls.handshake.type == 1` | Client Hello — **SNI shows the domain** even though the payload is encrypted |
| `tls.handshake.extensions_server_name contains "<string>"` | Find a suspect domain in encrypted traffic |
| `tls.handshake.type == 11` | Certificate — issuer and subject; self-signed and junk values are a signal |
| `tls.handshake.type == 2` | Server Hello — cipher and version chosen |
| `tls && ip.addr == <C2 ip>` | Everything encrypted going to one destination |

## C2 and beaconing

| Filter | What it answers |
| --- | --- |
| `ip.addr == <C2 ip>` | Full conversation with a known bad address |
| `tcp.flags.syn == 1 and tcp.flags.ack == 0` | Connection attempts only — the beacon rhythm |
| `tcp.flags.reset == 1` | Refused connections — dead infrastructure or sinkholed |
| `tcp.port == 443 and !tls` | Port 443 carrying something that is not TLS — a strong signal |
| `frame.len > 1000 and ip.src == <host>` | Large outbound frames — staged data leaving |

A beacon is a repeating interval, usually with jitter: a run like 30s, 32s, 29s, 31s is automated,
not a person browsing.

## Pulling files out

| Action | Notes |
| --- | --- |
| File → Export Objects → HTTP | Downloads carried over plain HTTP |
| File → Export Objects → SMB | Files moved across the network internally |
| File → Export Objects → IMF | Email messages, when SMTP is in the capture |
| Follow → TCP Stream | Read a whole conversation as text — scripts, commands, credentials |
| Follow → HTTP Stream | Single request and response pair in full |

Extracted payloads are live malware. Keep them inside the analysis VM, record the hash, and never
run them.

## Lateral movement and internal activity

| Filter | What it answers |
| --- | --- |
| `smb2` | File share access between internal hosts |
| `smb2.filename contains "PSEXESVC"` | PsExec service — classic remote execution |
| `dcerpc` | RPC — used by WMI and remote service control |
| `rdp or tcp.port == 3389` | Remote desktop sessions |
| `kerberos.msg_type == 11` | AS-REP — authentication events worth timelining |
| `ip.src == <internal> and ip.dst == <internal> and tcp.flags.syn == 1` | East-west connection attempts |

## Email

| Filter | What it answers |
| --- | --- |
| `smtp` | Mail transfer in the capture |
| `smtp.req.command == "MAIL"` | Sender addresses |
| `imf` | Message headers and bodies |

## tshark equivalents

Commands paste into a case report; GUI clicks do not. Prefer these when recording evidence.

```bash
# Capture overview
capinfos file.pcap

# Every conversation, sorted by bytes
tshark -r file.pcap -q -z conv,tcp

# Protocol breakdown
tshark -r file.pcap -q -z io,phs

# Host names seen via DHCP
tshark -r file.pcap -Y "dhcp" -T fields -e dhcp.option.hostname | sort -u

# User accounts via Kerberos, machine accounts removed
tshark -r file.pcap -Y "kerberos.CNameString" -T fields -e kerberos.CNameString | sort -u | grep -v '\$'

# Every domain requested over TLS
tshark -r file.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.extensions_server_name | sort -u

# Every HTTP request as host + URI
tshark -r file.pcap -Y "http.request" -T fields -e http.host -e http.request.uri | sort -u

# Intervals between connection attempts to one destination — beacon check
tshark -r file.pcap -Y "ip.dst==<C2 ip> && tcp.flags.syn==1" -T fields -e frame.time_epoch \
  | awk 'NR>1 {printf "%.1f\n", $1-prev} {prev=$1}'
```

## Filters added per case

Append here as each case teaches a new one — filter, what it answered, which case.

| Filter | What it answered | Case |
| --- | --- | --- |
| `ip.addr == <C2 ip>` | Find the internal host talking to a known-bad address | 01 |
| `dhcp` | Client host name from Option 12 in the DHCP Request | 01 |
| `kerberos.CNameString` | User account that authenticated to the domain | 01 |
| `frame contains "<string>"` | Search every packet in the capture for a string | 01 |
