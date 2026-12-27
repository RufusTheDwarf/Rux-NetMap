<h1 align="center">Discovery // What Is Sent and What It Proves</h1>

A scan has a declared perimeter, a plan shown before it starts and a global time limit. Every method below can be switched
off, and none of them runs without a confirmation.

<h2 align="center">Profiles // Seven Levels of Curiosity</h2>

| Profile | What it does | Packets per device | Rights |
|---|---|---|---|
| Passive Inventory | Reads the neighbour tables, the routes and the resolver cache of this computer | None | None |
| Quick Discovery | Finds the devices that answer, with their names and announced services | Two to seven per address | None |
| Standard Inventory | Adds the 200 most common TCP ports and what the services announce | About 200 | None |
| Service Identification | Adds versions, certificates and host keys on 1000 TCP ports | Several thousand | None |
| OS Identification | Adds the system detection of Nmap | About 30 more, crafted | Raw packets |
| Defensive Configuration Audit | Adds the security settings of TLS, SSH, SMB, RDP, DNS and mail, and eleven UDP ports | Several thousand | Raw packets for UDP |
| Authorized Lab Diagnostics | Runs the ports, protocols and scripts you choose | Your choice | Depends on the choice |

The same text is displayed by the program before the confirmation, with the limits and the risks of each profile:

```bash
ruxnetmap discover 192.168.50.0/24 --profile standard --dry-run
```

<h2 align="center">Finding Devices // Methods and Evidence</h2>

| Method | Where it works | What an answer proves |
|---|---|---|
| ARP (RFC 826) | Local link, IPv4 | A network card uses this address now |
| Neighbor Discovery (RFC 4861) | Local link, IPv6 | The same, for IPv6 |
| ICMP echo (RFC 792, RFC 4443) | Everywhere it is not filtered | The address answers, with its latency |
| TCP connection to 443, 80, 22, 445 and 3389 | Routed targets that ignore ICMP | An acceptance and a refusal both prove a presence |
| Neighbour table of the system | Local link | A recent exchange, without a new packet |

On Linux, raw ARP needs the `CAP_NET_RAW` capability. Without it, a normal datagram makes the system resolve the address,
and Rux-NetMap reads the result in the neighbour table. On Windows, the `SendARP` and ICMP functions of the system are used,
so administrator rights are not needed.

An IPv6 subnet has far too many addresses to be tested one by one. Rux-NetMap tests the neighbours it finds, and says so.

<h2 align="center">Names and Announcements // What Devices Say</h2>

| Source | Content |
|---|---|
| DNS | Reverse name of each address, then the addresses of this name. A disagreement becomes a finding |
| mDNS and DNS-SD (RFC 6762, RFC 6763) | Host name, services, model |
| SSDP and UPnP description | Type, manufacturer, model, serial number |
| NetBIOS (RFC 1002) | Workstation name, workgroup, hardware address |
| SNMPv3 | Name, description, interfaces, neighbours, forwarding table, with an account given by the administrator |
| TLS, SSH, HTTP | Certificate, algorithms, host keys, title and server of the first page |

Queries go only to the DNS servers configured on the computer that have a private address. A public resolver never receives
the names or addresses of the private network.

A device can announce an address for its UPnP description. Rux-NetMap reads it only when it designates the device itself,
with a size limit, and never follows a redirection.

<h2 align="center">Distant Networks // Routes</h2>

For targets behind a router, Rux-NetMap sends packets with a limited lifetime and records who reports their end. A router
that stays silent is shown as unknown. A path is drawn only when its destination answered. A new subnet discovered this way
is reported and never scanned by itself.

<h2 align="center">Nmap // An Optional and Independent Program</h2>

When Nmap is installed, it tests the ports and recognises the services of the devices already found. Rux-NetMap:

- starts it with a list of arguments, never through a shell, and passes the exact list of addresses in a file;
- reads its XML output while it runs, with a parser that refuses entities, external references and oversized documents;
- accepts only the scripts listed below, and checks their categories in the installed version before each use;
- keeps the results already read when the scan is stopped.

The categories `brute`, `dos`, `exploit`, `external`, `fuzzer`, `malware` and `vuln` are always refused. A script that Nmap
declares as `intrusive`, `auth` or `broadcast` is refused too, except the two of the second list, which need a separate
confirmation.

| Script | What it does |
|---|---|
| `ssl-cert` | Reads the certificate, including after STARTTLS |
| `ssh-hostkey` | Reads the public host keys |
| `ssh2-enum-algos` | Lists the algorithms offered by the SSH server |
| `sshv1` | Checks whether the obsolete SSH version 1 is accepted |
| `sslv2` | Checks whether the obsolete SSL version 2 is accepted |
| `http-title` | Reads the title of the first page |
| `http-security-headers` | Reads the security headers of the first page |
| `smb-protocols` | Lists the accepted SMB dialects |
| `smb2-security-mode` | Reads the SMB signing requirement |
| `smb-security-mode` | Reads the security mode of SMB version 1 |
| `smb-os-discovery` | Reads the system and names announced by SMB version 1 |
| `nbstat` | Reads the NetBIOS name table |
| `rdp-enum-encryption` | Lists the security layers accepted by Remote Desktop |
| `rdp-ntlm-info` | Reads the names and version announced by Remote Desktop |
| `snmp-info` | Reads the SNMPv3 engine identifier, without any community or account |
| `ntp-info` | Reads the time and version announced by NTP |
| `rpcinfo` | Lists the registered RPC programs |
| `nfs-showmount` | Lists the NFS exports |
| `dns-recursion` | Checks whether the DNS server resolves names for anyone |
| `dns-nsid` | Reads the identity announced by the DNS server |
| `mysql-info` | Reads the greeting of MySQL and MariaDB |
| `ms-sql-info` | Reads the version announced by SQL Server |
| `mongodb-info` | Reads the build information of MongoDB |
| `redis-info` | Reads the version of Redis when it requires no password |
| `vnc-info` | Lists the security types accepted by VNC |
| `ldap-rootdse` | Reads the public root entry of the directory |
| `smtp-commands` | Lists the extensions offered by the mail server |
| `imap-capabilities` | Lists the IMAP capabilities |
| `pop3-capabilities` | Lists the POP3 capabilities |
| `ftp-syst` | Reads the system announced by the FTP server |
| `cups-info` | Lists the printers shared by CUPS |
| `ipmi-version` | Reads the IPMI version of a management controller |

With a separate confirmation:

| Script | What it does |
|---|---|
| `ssl-enum-ciphers` | Tests every cipher suite of every TLS version |
| `ftp-anon` | Checks whether the FTP server accepts anonymous access |

Without Nmap, Rux-NetMap tests a list of useful ports itself and reads greetings, HTTP headers, certificates and SSH
algorithms. The versions are then limited to what the services announce.

<h2 align="center">Limits // Protecting the Network</h2>

| Setting | Default | Accepted values |
|---|---|---|
| Simultaneous probes | 32 | 1 to 128 |
| Packets per second | 200 | 1 to 2000 |
| Response time limit | 650 ms | 100 to 5000 ms |
| Global time limit | 120 minutes | 5 seconds to 24 hours |
| Addresses in one plan | 4096 | up to 65536 |

Above 1000 packets per second, the plan is marked as able to disturb the network and needs a second confirmation. A public
address needs an explicit acknowledgement in the perimeter.
