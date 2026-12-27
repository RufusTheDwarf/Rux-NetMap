<h1 align="center">Command Line // The Same Engine in a Terminal</h1>

`ruxnetmap` drives the same engine as the graphical interface: same perimeter, same plan, same agreement, same
inventory. `python -m ruxnetmap` is the same command. It only needs Python 3.11 or later. Nmap, when it is installed,
adds the complete port tests and the identification of versions and systems.

The outputs of this page come from the isolated laboratory of `lab/`, on a terminal of 100 columns. `...` replaces the
lines that were left out.

<h2 align="center">First Steps // From Nothing to an Inventory</h2>

`doctor` says what this computer can do, and how to correct the rest. It changes nothing, and no packet leaves the
computer.

```console
$ ruxnetmap doctor
Rux-NetMap 2.0.0rc1
Python 3.13.18, SQLite 3.55.0, Linux 6.18.44-fc-v5705, x86_64

Network
  Works    Network interfaces: eth0 192.168.50.100/24.
  Works    Echo requests (ICMP): Available to this user.
  Works    Address resolution (ARP): Direct requests. Addresses used twice are detected.

Programs
  Works    Nmap: Version 7.94SVN, /usr/bin/nmap, libpcap 1.10.4. 34 of the 34 reviewed scripts are
           usable.
  Works    Raw packets for Nmap: Available for the fast TCP scan, the UDP ports and the
           identification of systems.
  Works    Captures (TShark, dumpcap): tshark 4.2.2, dumpcap 4.2.2. This user can capture.
  Works    Throughput (iPerf3): Version 3.16, /usr/bin/iperf3.

...
```

A **workspace** holds one site or one customer, in its own database. Its **perimeter** is the list of the networks
that you may contact: nothing is sent outside of it.

```console
$ ruxnetmap workspace create Office --scope 192.168.50.0/24 --scope 192.168.60.0/24
The workspace Office is ready. It is now the current one.
To find the devices: ruxnetmap discover --profile quick
```

`discover` shows its complete plan, asks for your agreement, then displays what it found.

```console
$ ruxnetmap discover --profile quick
Quick Discovery (quick)
Finds the devices that answer, with their names and announced services.

Workspace    Office
Interface    eth0, 192.168.50.100/24
Targets      192.168.50.0/24, 192.168.60.0/24, 508 addresses
Tools        ICMP, ARP or neighbour discovery, TCP connection on five usual ports and route
             observation for routed targets, DNS, mDNS, SSDP and NetBIOS.
Permissions  None. On Linux, raw ARP needs the CAP_NET_RAW capability. Without it, the system
             resolves addresses.
Traffic      Two to seven small packets per address, limited by the chosen rate.
Pace         200 packets per second and 32 simultaneous tasks at most, 650 ms for each answer
Duration     Up to 21 s to test every address, then the names. Everything stops after 2 h 00 min.
Limits       A firewall can hide a device located behind a router. No port inventory.
Risks        Negligible. An intrusion detection system can report the sweep.

Start this discovery? [y/N] y
Address          Name                 Type             Maker           System            Risk  Known
192.168.50.1 +1  gw-lab.lab.test      Router           MikroTik        -                 Low   New
192.168.50.10    nas-01.local         NAS              Synology        Synology DSM      Low   New
192.168.50.20    printer-2f.local     Printer          HP              -                 -     New
192.168.50.30    old-camera.lab.test  Camera           Hikvision       -                 Low   New
192.168.50.41    PC-RECEPTION         Desktop          Dell            -                 Low   New
192.168.50.52    pi-meteo.local       Unknown          Raspberry Pi    -                 -     New
192.168.50.66    -                    IoT device       Gigaset         -                 -     New
192.168.50.77    -                    Unknown          Intel Corpora…  -                 High  New
192.168.50.100   vm                   Virtual machine  VMware, Inc.    Ubuntu 24.04.5…   -     New
192.168.60.2     sw-core.lab.test     Unknown          -               -                 -     New
192.168.60.10    web-01.lab.test      Unknown          -               -                 -     New
192.168.60.20    db-01.lab.test       Unknown          -               -                 -     New
No room for: Confidence. A wider terminal or --json shows them.

Run 1: completed, 20 s.
12 devices observed, 12 new.
5 open findings, 5 new.

Everything about a device: ruxnetmap device ADDRESS
What to correct: ruxnetmap findings
```

From there, `ruxnetmap device ADDRESS` tells everything about one device, `ruxnetmap findings` what should be
corrected, and `ruxnetmap COMMAND --help` the options of a command with examples.

`ruxnetmap workspace demo` opens a demonstration with 37 invented devices, to try the commands without a network.

<h2 align="center">Commands // One Role Each</h2>

| Command | Role |
|---|---|
| **First steps** | |
| `doctor` | Check what this computer can do, and how to correct the rest |
| `interfaces` | List the network interfaces of this computer |
| `workspace` | Workspaces: networks you may scan, settings, backups |
| `workspace list` | List the workspaces |
| `workspace create` | Create a workspace and make it the current one |
| `workspace use` | Choose the current workspace |
| `workspace show` | Perimeter, contents and settings of a workspace |
| `workspace demo` | Open a demonstration with invented devices |
| `workspace scope list` | List the networks and the exclusions |
| `workspace scope add` | Authorise a network, or exclude a part of it |
| `workspace scope remove` | Remove a network or an exclusion |
| `workspace snmp list` | List the accounts and the devices that accept them |
| `workspace snmp add` | Record an account created for reading |
| `workspace snmp remove` | Remove an account and erase its passwords |
| `workspace set` | Read or change the settings |
| `workspace backup` | Copy the database, even during a scan |
| `workspace export` | Write one archive to move the workspace elsewhere |
| `workspace restore` | Create a workspace from an archive or a backup |
| `workspace delete` | Move a workspace to the trash folder |
| **Network** | |
| `discover` | Find the devices and their services |
| `diagnostics` | Start from a symptom, or make one measurement |
| `diagnostics list` | List the symptoms and the measurements |
| `diagnostics computer` | Check the connection of this computer |
| `diagnostics internet` | The Internet does not work |
| `diagnostics device` | A device cannot be reached |
| `diagnostics names` | Names are not resolved |
| `diagnostics slow` | The network is slow |
| `diagnostics vanished` | A device disappeared |
| `diagnostics application` | An application does not answer |
| `diagnostics remote` | A service works on its device and not from the network |
| `diagnostics duplicate` | An address is used twice |
| `diagnostics certificate` | Read and verify the certificate of a service |
| `diagnostics dhcp` | Find the DHCP servers |
| `diagnostics ping` | Measure the answers of an address |
| `diagnostics trace` | List the routers on the way |
| `diagnostics port` | Test TCP ports |
| `diagnostics name` | Resolve a name with each DNS server |
| `diagnostics mtu` | Find the largest packet that crosses the path |
| `diagnostics results` | Read the diagnostics already carried out |
| `diagnostics reference` | Record the network settings of this computer as the expected ones |
| **Inventory** | |
| `inventory` | List and search the devices and their services |
| `device` | One device: evidence, corrections, merging |
| `device show` | Every value, with its source, its date and its confidence |
| `device set` | Correct or complete values by hand |
| `device tag` | Add tags |
| `device untag` | Remove tags |
| `device approve` | Declare that devices are known and expected |
| `device presence` | Declare a device removed, decommissioned or back |
| `device merge` | Declare that two entries are one device |
| `device split` | Detach one address into a device of its own |
| `device suggestions` | Entries that could be the same device |
| `device accept` | Accept a suggestion and merge both entries |
| `device dismiss` | Dismiss a suggestion |
| `topology` | Segments, cables and routes, with the certainty of each |
| `topology show` | Display the map, or write it as a drawing |
| `topology link` | Declare a cable that no device announces |
| `topology unlink` | Remove a declared cable |
| `history` | Timeline of the changes |
| `compare` | Compare two dates or two exported files |
| `runs` | Scans and imports already done |
| `runs list` | List the runs, the most recent first |
| `runs show` | Plan, coverage, tools and notices of one run |
| `runs rename` | Give a name to a run |
| **Audit** | |
| `findings` | Weaknesses to correct, with their evidence |
| `policy` | What you expect from the network, checked after each scan |
| `policy list` | List the policies |
| `policy add` | Add or replace a policy |
| `policy enable` | Enable a policy |
| `policy disable` | Disable a policy without deleting it |
| `policy remove` | Delete a policy |
| `policy check` | Compare the inventory with the policies |
| `vulnerabilities` | Public vulnerability data, kept on this computer |
| `vulnerabilities status` | Origin, date and size of the local data |
| `vulnerabilities update` | Download the public data |
| `vulnerabilities import` | Import public files that were already downloaded |
| `vulnerabilities show` | Describe one CVE and the devices to verify |
| **Exchange** | |
| `report` | Write a report |
| `import` | Add files produced by other tools to the inventory |
| `export` | Write the inventory in another format |

`scan`, `diag` and `vuln` are short names of `discover`, `diagnostics` and `vulnerabilities`. A group without a
command does the most usual thing: `ruxnetmap runs` lists the runs, `ruxnetmap runs 3` shows one of them, and
`ruxnetmap device nas-01` shows this device.

<h2 align="center">Perimeter // What May Be Contacted</h2>

```console
$ ruxnetmap workspace scope add 192.168.70.0/29 --label Plant --vlan 70
Network          Rule        Addresses  VLAN  Label
192.168.50.0/24  Authorised        256  -     -
192.168.60.0/24  Authorised        256  -     -
192.168.70.0/29  Authorised          8  70    Plant
```

`--exclude` protects a part of a network, for example a fragile controller. A network with public addresses is only
accepted with `--public`, which declares that you administer it. A target outside of the perimeter refuses the whole
plan:

```console
$ ruxnetmap discover 192.168.80.0/24 --profile quick
Error: Outside the authorised scope of this workspace: 192.168.80.0/24.
If you administer it, add it to the perimeter: ruxnetmap workspace scope add 192.168.80.0/24
```

The demonstration authorises nothing, because real devices can use the addresses that were invented for it. No
discovery starts from it, the diagnostics ignore it, and each command says that its devices are invented.

`workspace set` changes what a discovery uses when its options say nothing.

| Setting | Meaning |
|---|---|
| `interface` | Interface used by the discoveries, or auto |
| `profile` | Profile of a discovery that names none |
| `max_targets` | Addresses accepted in one discovery |
| `rate` | Packets per second |
| `workers` | Simultaneous tasks |
| `timeout_ms` | Milliseconds to wait for an answer |
| `certificate_days` | Days before the end of a certificate that raise a finding |
| `audit_disabled` | Audit rules that are not applied, separated by commas, or none |
| `internet_probe` | Site used to check the Internet access, or auto |
| `keep_days` | Days during which the runs are kept, 0 for ever |
| `keep_samples_days` | Days during which the measurements are kept, 0 for ever |
| `keep_snapshots` | Copies of the inventory kept to compare two dates |
| `keep_captures_days` | Days during which the captures are kept, 0 for ever |
| `captures_mb` | Megabytes that all the captures can use |

<h2 align="center">Discovery // Plan, Agreement, Result</h2>

| Target | Meaning |
|---|---|
| `192.168.50.10` | One address |
| `192.168.50.10-40` | A range |
| `192.168.50.0/24` | A network |
| `nas-01.example.net` | A name. Only its addresses inside of the perimeter are tested |
| `@servers.txt` | A file with one target per line. `#` starts a comment, `!` excludes a target |
| `scope` | The whole perimeter, which is also the default |

| Profile | What it does | Traffic |
|---|---|---|
| `passive` | Reads what this computer already knows: neighbour tables, routes and local name cache. | No packet is sent. |
| `quick` | Finds the devices that answer, with their names and announced services. | Two to seven small packets per address, limited by the chosen rate. |
| `standard` | Quick discovery, then the most common TCP ports of each device found and what their services announce. | About 200 packets per device found. |
| `services` | Identifies products, versions, certificates and host keys on 1000 TCP ports. | Several thousand packets per device with open services. |
| `os` | Adds the comparison of network behaviour with the signatures of Nmap. | Service Identification, plus about 30 crafted packets per device. |
| `audit` | Reads the security settings of the services found: TLS, SSH, SMB, RDP, DNS and mail. | Several thousand packets per device, with complete sessions up to authentication. |
| `lab` | Runs the ports, protocols and scripts you choose on equipment you control. | Depends on the options. All ports on one device represent at least 65 535 packets. |

`--dry-run` shows the plan and stops. Nothing is sent, and the commands of Nmap are complete:

```console
$ ruxnetmap discover 192.168.60.0/27 --profile lab --tcp 22,80,443 --udp 161 --script ssl-enum-ciphers --exclude 192.168.60.20 --dry-run
Authorized Lab Diagnostics (lab)
Runs the ports, protocols and scripts you choose on equipment you control.

Workspace    Office
Interface    eth0, 192.168.50.100/24
Targets      192.168.60.1-192.168.60.19, 192.168.60.21-192.168.60.30, 29 addresses
Excluded     192.168.60.20, 1 address
Tools        Nmap with chosen options, native route observation, SNMP on the equipment whose access
             you declared.
Permissions  Depends on the options. UDP and system detection need raw packets.
Traffic      Depends on the options. All ports on one device represent at least 65 535 packets.
Pace         200 packets per second and 32 simultaneous tasks at most, 650 ms for each answer
Duration     Up to 1 s to test every address, then the ports of the devices found. Everything stops
             after 2 h 00 min.
Limits       Only reviewed scripts are accepted.
Risks        High with sensitive options, which need a separate confirmation.

Nmap commands
  /usr/bin/nmap --datadir /usr/share/nmap --privileged -sS -p T:22,80,443 -n -Pn --max-rate 100 --host-timeout 60m --stats-every 2s -sV --script ssl-enum-ciphers --script-timeout 60s -iL - -oX -
  /usr/bin/nmap --datadir /usr/share/nmap --privileged -sU -p U:161 -n -Pn --max-rate 100 --host-timeout 60m --stats-every 2s -sV --version-intensity 2 --script ssl-enum-ciphers --script-timeout 60s -iL - -oX -

Can disturb fragile equipment
  ssl-enum-ciphers opens hundreds of connections per port, which can disturb small devices.
```

- The profile `lab` runs the ports and the scripts that you choose. `discover --list-scripts` lists the scripts that
  were reviewed. No other one is accepted.
- Methods that can disturb fragile equipment are listed apart. They need `--accept-disruptive`, even with `--yes`.
- `--rate`, `--workers`, `--timeout` and `--time-limit` change the pace. `--max-targets` accepts a larger plan.
- One plan leaves by one interface, the one of the routes, or the one named by `--interface`.
- `--no-nmap` only uses the functions of Rux-NetMap. `--elevate` asks the system for administrator rights for Nmap
  alone.

Ctrl+C stops the scan and keeps what it found. The run records the reason and the addresses that were really tested,
so that no device is declared missing by mistake. A second Ctrl+C leaves at once. A terminal that is closed stops the
scan in the same way, unless the command was started with `nohup`.

```console
$ ruxnetmap discover 192.168.60.0/27 --profile services --yes
...
Stopping. What was obtained is kept. Press Ctrl+C again to leave at once.
Address          Name              Type     Confidence       Maker     Risk  Known
192.168.50.1 +1  gw-lab.lab.test   Router   High confidence  MikroTik  Low   Before
192.168.60.2     sw-core.lab.test  Unknown  -                -         -     Before
192.168.60.10    web-01.lab.test   Unknown  -                -         -     Before
192.168.60.20    db-01.lab.test    Unknown  -                -         -     Before

Run 2: stopped by the operator, 6.7 s.
4 devices observed.
5 open findings.

Everything about a device: ruxnetmap device ADDRESS
What to correct: ruxnetmap findings
```

Without a terminal, nothing starts unless `--yes` is given. This scheduled task sends a message when an unknown device
appears. It names its workspace, because the current one is the last that was used:

```bash
ruxnetmap -w Office discover --yes --quiet > /dev/null
ruxnetmap -w Office compare --fail-on new --quiet > new.txt
[ $? -eq 1 ] && mail -s "New device" admin@example.net < new.txt
```

<h2 align="center">Network Equipment // SNMP Accounts</h2>

The profiles from `standard` to `lab` read the tables of the switches and of the routers: names, interfaces, neighbours
announced by LLDP or CDP, and addresses learned by each port. They need an account that the administrator of the
equipment created for reading, and the optional extra `rux-netmap[snmp]`.

```console
$ ruxnetmap workspace snmp add Core 192.168.60.2 --user reader
Authentication password of Core:
Encryption password of Core:
The SNMP access Core is recorded for 192.168.60.2.
Note: The passwords stay in memory until Rux-NetMap is closed: this session offers no credential
store. Each discovery asks for them again.
To read its tables: ruxnetmap discover --profile standard
```

```console
$ ruxnetmap workspace snmp
Name  Addresses     Version  User    Protection        Password
Core  192.168.60.2  3        reader  SHA-256, AES-128  Asked by each discovery
```

- An account is only presented to the addresses of its access, inside the perimeter, and the plan names it. Nothing is
  written to a device, and no usual community is ever tried.
- The passwords are typed, or read from the standard input, one per line. There is no option for them, because every
  user of a computer can read its command lines. The credential store of the system keeps them: Windows Credential
  Manager, macOS Keychain, or the store of a Linux desktop. Without one, each discovery started from a terminal asks
  for them, and a scheduled one leaves this equipment unread.
- SNMPv2c, no encryption, MD5 and DES need `--accept-weak`, and stay announced as weak.

<h2 align="center">Search // Devices and Services</h2>

```console
$ ruxnetmap inventory type:server,nas port:443,5001
Address        Name             Type    Maker     System        Open ports          Presence  Risk
192.168.50.10  nas-01.local     NAS     Synology  Synology DSM  21, 139, 445 +3     Observed  Medium
192.168.60.10  web-01.lab.test  Server  -         Ubuntu 24.04  22, 80, 443         Observed  Low
No room for: Confidence. A wider terminal or --json shows them.

2 of 12 devices.
```

A space means and, a comma means or, a leading minus excludes. A word without a field is searched in the names, the
addresses, the makers, the models and the systems. `*` replaces any text and `=` asks for the exact value. Quote what
the shell would interpret: `"seen:>30d"`, `"name:web*"`.

| Field | Meaning |
|---|---|
| `ip:` | Address, network or start of an address |
| `network:` | Network in CIDR form |
| `mac:` | Hardware address, whole or in part |
| `name:` | Host name or alias |
| `vendor:` | Maker of the device or of its network card |
| `model:` | Model |
| `type:` | Type of device |
| `os:` | Operating system |
| `firmware:` | Firmware |
| `serial:` | Serial number |
| `role:` | Role, such as gateway or dns-server |
| `port:` | Open port, range or comparison |
| `proto:` | Transport protocol |
| `service:` | Protocol of a service. tls and unknown are accepted |
| `software:` | Product behind a service |
| `version:` | Version of this product, or unknown |
| `cert:` | Certificate: expired, self-signed, untrusted or <30d |
| `opened:` | Age of the first detection of a service |
| `cve:` | Vulnerability to verify on the device |
| `finding:` | Open finding, by rule |
| `risk:` | Highest severity of the open findings |
| `status:` | Presence during the last scan |
| `tag:` | Tag |
| `location:` | Location |
| `owner:` | Owner |
| `notes:` | Notes |
| `vlan:` | VLAN |
| `criticality:` | Criticality given by the operator |
| `approved:` | Reviewed by the operator |
| `seen:` | Age of the last observation |
| `first:` | Age of the first observation |
| `latency:` | Response time in milliseconds |

`--services` applies the search to the services and lists them one by one:

```console
$ ruxnetmap inventory --services service:http,https network:192.168.60.0/24
Address        Device            Port     Service  Software      Confidence       Last seen
192.168.50.1   gw-lab.lab.test   tcp/80   http     -             High confidence  2026-12-26 23:49
192.168.50.1   gw-lab.lab.test   tcp/443  https    -             High confidence  2026-12-26 23:49
192.168.60.2   sw-core.lab.test  tcp/80   http     -             High confidence  2026-12-26 23:49
192.168.60.10  web-01.lab.test   tcp/80   http     nginx 1.24.0  High confidence  2026-12-26 23:49
192.168.60.10  web-01.lab.test   tcp/443  https    nginx 1.24.0  High confidence  2026-12-26 23:49
```

The columns adapt to the terminal: the least useful ones disappear first, and the names of the missing ones are given.
An address is never cut. `--columns address,name,mac,serial` chooses them. A file or another program receives every
column.

<h2 align="center">Evidence // Why a Value Is Shown</h2>

```console
$ ruxnetmap device web-01
web-01.lab.test
Server, probable

Presence    Observed
Last seen   2026-12-26 23:49
First seen  2026-12-26 23:48
Response    0.3 ms
Identifier  c9784a3a-7e47-5501-b73a-d83e80303c65

Addresses
Address        Hardware address  State    Last seen
192.168.60.10  -                 Current  2026-12-26 23:49

Values
Attribute         Value                  Confidence  Source                Observed
Name              web-01.lab.test        Probable    DNS, reverse name     2026-12-26 23:49
Type              Server                 Probable    Classification rules  2026-12-26 23:49
Operating system  Ubuntu 24.04           Probable    Service banner, ssh   2026-12-26 23:49
Page title        Lab intranet           Probable    HTTP, tcp/443         2026-12-26 23:49
Web server        nginx/1.24.0 (Ubuntu)  Probable    HTTP, tcp/443         2026-12-26 23:49

Technical details
Attribute     Value  Confidence  Source             Observed
Time to live  63     Probable    ICMP, echo answer  2026-12-26 23:49

Services
Port     State  Service  Software       Confidence       Source              Last seen
tcp/22   Open   ssh      OpenSSH 9.6p1  High confidence  Nmap, banner        2026-12-26 23:49
tcp/80   Open   http     nginx 1.24.0   High confidence  Nmap, page headers  2026-12-26 23:49
tcp/443  Open   https    nginx 1.24.0   High confidence  Nmap, page headers  2026-12-26 23:49

Certificates
Port     Issued to             Issuer               Valid until  Trust              TLS versions
tcp/443  web-01.lab.test,      CN=web-01.lab.test,  2027-01-07   self-signed        TLSv1.2, TLSv1.3
         intranet.lab.test     O=Rux Lab                         certificate

Open findings
Severity       Finding                                          Service  Identifier
Low            The certificate expires soon                     tcp/443  f1dc83db
Informational  The certificate is not trusted by this computer  tcp/443  324fa8b2
...
```

`--evidence` adds every observation, including the ones that were not retained, and the rules that decided the type. A
device that is only described by an imported file has no "Last seen": nothing answered yet.

Your corrections always win, and the automatic values stay visible next to them:

```console
$ ruxnetmap device set 192.168.50.30 alias="Entrance camera" location="Hall" type=camera
old-camera.lab.test. Alias: Entrance camera; Location: Hall; Type: Camera.
```

- `device approve` declares that a device is expected. From then on, the audit reports the devices that nobody
  approved and the services that appear on the approved ones. Approve after a discovery that tested the ports.
- `device presence 192.168.50.30 decommissioned` declares what a scan cannot know. A device that does not answer is
  never removed by itself.
- `device merge` and `device split` correct the identity of the devices. `device suggestions` lists the entries that
  could be one device. Nothing is merged without you.

<h2 align="center">Findings and Policies // What to Correct</h2>

```console
$ ruxnetmap findings --severity medium
  Device            Address        Service   Confidence       Status  Identifier

High: Telnet carries credentials in clear
  sw-core.lab.test  192.168.60.2   tcp/23    High confidence  New     37b33a1d

High: Two devices use the address 192.168.50.77
  192.168.50.77     192.168.50.77  -         High confidence  New     0f7f3673

Medium: A web page asks for a password without encryption
  Entrance camera   192.168.50.30  tcp/80    High confidence  New     4edf5e5f
  sw-core.lab.test  192.168.60.2   tcp/80    High confidence  New     99911dc0

Medium: FTP can accept credentials in clear
  nas-01.local      192.168.50.10  tcp/21    Probable         New     f7ed60c9

Medium: SSH version 1 is accepted
  sw-core.lab.test  192.168.60.2   tcp/22    High confidence  New     835def50

Medium: The Redis database can be reached from another segment
  db-01.lab.test    192.168.60.20  tcp/6379  Low confidence   New     127fd8f2

Medium: The certificate has expired
  nas-01.local      192.168.50.10  tcp/5001  High confidence  New     73fd19d5

8 findings.
To understand one of them: ruxnetmap findings IDENTIFIER
```

The severity says how bad it would be, the confidence how sure the observation is. The first characters of the
identifier are enough to read the whole explanation:

```console
$ ruxnetmap findings 37b33a1d
Telnet carries credentials in clear

Severity    High
Confidence  High confidence
Status      New
Kind        Configuration
Device      sw-core.lab.test, 192.168.60.2
Service     tcp/23
Seen        from 2026-12-26 23:49 to 2026-12-26 23:49
Identifier  37b33a1dfe8653ddafbf573b00c176e8

What it means
This protocol sends the user name, the password and the session without encryption.

Evidence
tcp/23 is open and was identified as telnet.

Impact
Anyone able to read the traffic between the client and the device obtains the credentials.

What to do
Disable the service and use SSH or another encrypted protocol. If the device offers nothing else,
restrict access to an administration segment.

References
https://www.rfc-editor.org/rfc/rfc4251
```

`findings IDENTIFIER --set accepted --note "Test bench"` records your decision. The number of a CVE designates it on
every device. A finding that is no longer observed is resolved by itself, and it opens again if it returns.

A **policy** says what you expect. It is checked at once, then after each scan.

```console
$ ruxnetmap policy add "No Telnet" --kind forbidden --services service:telnet --severity high
The policy No Telnet is recorded. Every device: no service:telnet.
1 new finding.
  Device            Address       Service  Confidence       Status  Identifier

High: No Telnet: forbidden service
  sw-core.lab.test  192.168.60.2  tcp/23   High confidence  New     a93f6bae
```

`policy add --help` describes the five kinds: access from given networks, allowed ports, forbidden services, segment
and minimum version.

<h2 align="center">Vulnerabilities // Public Data, Local Comparison</h2>

`vulnerabilities update` downloads the files of the NVD, of the CISA and of FIRST. Only whole public files are
requested: no product, version or address of your networks is sent. `vulnerabilities import` reads the same files on a
computer without Internet access.

A version announced on the network never proves a flaw. The possible vulnerabilities are counted apart from the
findings, never raise the risk of a device, and are ordered by observed exploitation, probability and score.

```console
$ ruxnetmap vulnerabilities
Data                                       Published   Imported          Records
NVD, 2002 to 2026                          2026-12-23  2026-12-23 17:00  448 388
CISA, known exploited vulnerabilities      2026-12-22  2026-12-23 17:00    1 863
Debian packages, corrected versions (OSV)  2026-12-23  2026-12-23 17:00    2 697

543 MB on this computer.
```

```console
$ ruxnetmap findings --refresh --kind vulnerability
33 new possible vulnerabilities.

Possible vulnerabilities. A version announced on the network never proves a flaw
  CVE              Severity  CVSS  Software       Device          Service  Identifier
  CVE-2026-60002   Critical   9.4  OpenSSH 9.2p1  pi-meteo.local  tcp/22   dd56c6a1
  CVE-2026-35385   High       8.1  OpenSSH 9.2p1  pi-meteo.local  tcp/22   9c437924
  CVE-2026-35386   High       8.1  OpenSSH 9.2p1  pi-meteo.local  tcp/22   0427ab96
  CVE-2026-35414   High       8.1  OpenSSH 9.2p1  pi-meteo.local  tcp/22   050707cb
  CVE-2026-106583  High       7.8  OpenSSH 9.2p1  pi-meteo.local  tcp/22   6f95d9ce
...
```

A distribution corrects its packages without changing their version. When the exact revision is not visible, the
answer is "insufficient information", and never that a device is safe:

```console
$ ruxnetmap vulnerabilities show CVE-2026-3497
...
Devices to verify in the workspace Office
Device           Address        Service  Software       Answer                    Status
pi-meteo.local   192.168.50.52  tcp/22   OpenSSH 9.2p1  Potentially affected      New
web-01.lab.test  192.168.60.10  tcp/22   OpenSSH 9.6p1  Insufficient information  New
db-01.lab.test   192.168.60.20  tcp/22   OpenSSH 9.6p1  Insufficient information  New
No room for: Confidence. A wider terminal or --json shows them.
```

<h2 align="center">Changes // Timeline and Comparison</h2>

Each discovery and each import is a run, with its own copy of the inventory.

```console
$ ruxnetmap runs
Run  Started           Profile   Status                   Duration  Answered  Targets
  3  2026-12-26 23:49  standard  Completed                    38 s        14  192.168.50.0/24 +2
  2  2026-12-26 23:49  services  Stopped by the operator     6.7 s         4  192.168.60.0/27
  1  2026-12-26 23:48  quick     Completed                    20 s        13  192.168.50.0/24 +1
```

```console
$ ruxnetmap compare 1 last
Before  2026-12-26 23:49:01, 12 devices, quick, Office
After   2026-12-26 23:49:47, 12 devices, standard, Office

Devices that changed (9)
  gw-lab.lab.test, 192.168.50.1
    Operating system: MikroTik RouterOS
    New address 192.168.70.1
    tcp/22 is open, ssh
    tcp/80 is open, http
    tcp/443 is open, https
    New finding: SSH offers obsolete algorithms (tcp/22)
    New finding: The web interface of this router is served without encryption (tcp/80)
    New finding: The certificate is not trusted by this computer (tcp/443)
  nas-01.local, 192.168.50.10
    tcp/21 is open, ftp
    tcp/139 is open, netbios-ssn
    tcp/445 is open, microsoft-ds
    tcp/548 is open, afp
    tcp/5000 is open, http nginx
    tcp/5001 is open, https nginx
    New finding: The certificate has expired (tcp/5001)
    New finding: FTP can accept credentials in clear (tcp/21)
...
```

A side of the comparison is the number of a run, `last`, `previous`, `now`, or an inventory exported in JSON, even by
another computer. The possible vulnerabilities are counted, and `--json` names them. `history` tells the same events in
the order of time, for one device, one run or a period: `history --run last`.

<h2 align="center">Diagnostics // From a Symptom to Its Cause</h2>

```console
$ ruxnetmap diagnostics

Start from a symptom
  Command                  Symptom
  computer                 Check the connection of this computer
  internet                 The Internet does not work
  device TARGET            A device cannot be reached
  names [TARGET]           Names are not resolved
  slow [TARGET]            The network is slow
  vanished TARGET          A device disappeared
  application TARGET:PORT  An application does not answer
  remote TARGET:PORT       A service works on its device and not from the network
  certificate TARGET:PORT  A certificate is refused
  duplicate [TARGET]       An address is used twice
  dhcp                     Find the DHCP servers

Make one measurement
  Command             Result
  ping TARGET         answers, loss and regularity of an address
  trace TARGET        routers on the way
  port TARGET         state of TCP ports
  name TARGET         answers of each DNS server
  certificate TARGET  dates, names, chain and versions of TLS
  mtu TARGET          largest packet that crosses the path
  dhcp                servers that offer an address

For example: ruxnetmap diagnostics device 192.168.1.10
No room for: What is checked. A wider terminal or --json shows them.
```

Each step is displayed as soon as it is known, with what was measured, what it suggests and what to do. A suggestion
is always presented as such.

```console
$ ruxnetmap diagnostics certificate nas-01.lab.test:5001
A certificate is refused, by the interface eth0.
Traffic: DNS questions, echo requests, then about six connections to the port, closed before any
login.

Works         Network interface of this computer. The interface eth0 is active and has an address.
                eth0: 192.168.50.100/24.
                Hardware address 00:50:56:4C:41:42, MTU 1500.
                Speed of the link: 10000 Mbit/s.
                Gateway: 192.168.50.1. DNS: 192.168.50.1.
Works         Resolution of nas-01.lab.test. nas-01.lab.test designates 192.168.50.10.
                192.168.50.1: nas-01.lab.test gives 192.168.50.10 in 0.3 ms.
                The programs of this computer obtain 192.168.50.10.
Works         What the inventory knows. nas-01.local was observed during the last scan.
                nas-01.local: 192.168.50.10, last seen on 2026-12-26 23:49 UTC.
                Hardware address 00:11:32:4C:41:42, Synology.
                Open ports at the last scan: tcp/21, tcp/139, tcp/445, tcp/548, tcp/5000, tcp/5001.
                2026-12-26: tcp/5001 is open, https
                2026-12-26: tcp/5000 is open, http
                2026-12-26: tcp/21 is open, ftp
Works         Route to 192.168.50.10. 192.168.50.10 is on the network of this computer.
                Route used: 192.168.50.0/24 by eth0.
Works         Owner of the address 192.168.50.10. One device answers for 192.168.50.10.
                00:11:32:4C:41:42, made by Synology, answers for this address.
Works         Echo of 192.168.50.10. 192.168.50.10 answers in 0.0 ms.
                192.168.50.10: 4 of 4 answers, 0.0 ms on average, 0.0 ms of jitter.
Works         TCP port 5001 of 192.168.50.10. The port 5001 accepts connections.
                Answer in 0.1 ms.
                Inventory: nginx, last seen open on 2026-12-26.
Problem       Certificate of nas-01.lab.test, port 5001. The certificate expired on 2026-11-26.
                Subject CN=synology, O=Rux Lab, issued by CN=synology, O=Rux Lab.
                Names: synology.
                Valid from 2025-11-21 to 2026-11-26. Today is 2026-12-26.
                Versions accepted: TLSv1.2, TLSv1.3.
                Check of the chain: self-signed certificate.
                Another problem: The certificate was not issued for nas-01.lab.test.
              Hypothesis  The automatic renewal failed, nobody renewed it, or the clock of this
                          computer is wrong.
              Correction  Renew the certificate, then reload the service.

Conclusion: Certificate of nas-01.lab.test, port 5001: The certificate expired on 2026-11-26.
Kept under the number 1. To write a report: ruxnetmap report support --diagnostic 1 --output diagnostic.html
```

```console
$ ruxnetmap diagnostics port 192.168.60.20 22,3306
Works         TCP port 22 of 192.168.60.20. The port 22 accepts connections.
                Answer in 0.2 ms.
                Inventory: OpenSSH 9.6p1, last seen open on 2026-12-26.
Problem       TCP port 3306 of 192.168.60.20. The port 3306 does not answer.
                Two connection attempts stayed without answer.
              Hypothesis  A firewall ignores the connection, on the device or on the way.
              To do next  Try from a computer of the same network as the device.
              Correction  Allow this port from this network in the firewall.
```

A target is an address, a name, the address of a web page, or an alias or a hardware address of the inventory. A
diagnostic only contacts what this computer already uses, what you name, and what the perimeter contains. A destination
outside of it needs `--outside`, for this command only. The names of the inventory are never sent to a public DNS
server.

`diagnostics results` lists the diagnostics that were kept. `diagnostics reference` records the network settings while
everything works, so that the next diagnostics can say what is different.

<h2 align="center">Map, Reports and Files // What Leaves the Program</h2>

```console
$ ruxnetmap topology

192.168.50.0/24, 9 devices
  Address         Device            Type             Presence  Certainty
  192.168.50.1    gw-lab.lab.test   Router           Observed  Confirmed
  192.168.50.10   nas-01.local      NAS              Observed  Confirmed
  192.168.50.20   printer-2f.local  Printer          Observed  Confirmed
  192.168.50.30   Entrance camera   Camera           Observed  Confirmed
  192.168.50.41   PC-RECEPTION      Desktop          Observed  Confirmed
  192.168.50.52   pi-meteo.local    Server           Observed  Confirmed
  192.168.50.66   -                 IoT device       Observed  Confirmed
  192.168.50.77   -                 Unknown          Observed  Confirmed
  192.168.50.100  vm                Virtual machine  Observed  Confirmed

192.168.60.0/24, 4 devices
  Address        Device            Type     Presence  Certainty
  192.168.60.1   gw-lab.lab.test   Router   Observed  Confirmed
  192.168.60.2   sw-core.lab.test  Unknown  Observed  Inferred
  192.168.60.10  web-01.lab.test   Server   Observed  Inferred
  192.168.60.20  db-01.lab.test    Server   Observed  Inferred

192.168.70.0/29, Plant, VLAN 70, 1 device
  Address       Device           Type    Presence  Certainty
  192.168.70.1  gw-lab.lab.test  Router  Observed  Confirmed

...
```

Each relation has its certainty, and a cable is never guessed. `topology link` declares the ones that no device
announces. `topology --output map.svg` draws the map. `.graphml` and `.dot` are for Gephi, yEd and Graphviz.

```console
$ ruxnetmap report --output audit.html --author "A. Keller"
audit.html
474 kB written.
```

`report --help` and `export --help` list the formats, `import --help` the files that can be read. `--anonymous`
replaces the names, the addresses and the serial numbers in a report, and leaves its author out. An existing file is
only replaced with `--force`.

`workspace backup` copies the database, `workspace export` writes one archive for another computer, and `workspace
restore` creates a workspace from either of them. `workspace delete` moves a workspace to the trash folder.

<h2 align="center">Global Options // Accepted Everywhere</h2>

| Option | Meaning |
|---|---|
| `-w`, `--workspace NAME` | Work in this workspace, without making it the current one |
| `--json` | Give one JSON document on the standard output, even for an error |
| `--lang en`, `--lang fr` | Language of the texts |
| `--color auto`, `always`, `never` | Colours. They only repeat what the words already say |
| `-q`, `--quiet` | Only the result and the errors |
| `-v`, `--verbose` | Show the log while the command works |
| `--version` | Show the version |

| Variable | Meaning |
|---|---|
| `RUX_HOME` | Folder of the data, for a portable installation or a test |
| `RUX_LANG` | Language, once for all |
| `RUX_WORKSPACE` | Workspace used when `--workspace` is not given |
| `NO_COLOR` | Disables the colours |
| `COLUMNS` | Width of the tables, when the terminal does not tell it |

The results are written on the standard output. The progress, the notices, the questions and the errors are written on
the error output, so that a redirection only receives the results. Dates are displayed in the time zone of this
computer, and written in UTC in JSON.

<h2 align="center">Exit Codes // For Scripts and Scheduled Tasks</h2>

| Code | Name | Meaning |
|---|---|---|
| 0 | `ok` | Done |
| 1 | `attention` | The answer is a problem: a limit given with `--fail-on`, a diagnostic that failed or proves nothing, a computer that `doctor` finds unable to work |
| 2 | `error` | The request cannot be satisfied as it is written |
| 3 | `refused` | Refused by the safety rules, or not confirmed |
| 4 | `partial` | Stopped before the end, or completed in part. What was obtained is kept |
| 5 | `unavailable` | A program, a right or an optional component is missing, or a publisher cannot be reached |
| 70 | `defect` | Unexpected error, described in the log |
| 130 | `interrupted` | Left with Ctrl+C |

`--fail-on` exists for `findings` and `policy check` with a severity, and for `compare` with `new`, `missing` or
`change`. The possible vulnerabilities only count with `findings --kind vulnerability --fail-on critical`:

```console
$ ruxnetmap findings --fail-on high --quiet > findings.txt; echo $?
1
```

<h2 align="center">JSON // One Document for Each Command</h2>

Every command accepts `--json` and gives one object. A key never changes its meaning and never disappears while
`schema` stays the same, but new ones can appear.

| Key | Content |
|---|---|
| `schema` | Version of this structure, 1 |
| `generator`, `command` | Program and command that wrote the document |
| `status`, `exit_code` | Name and number of the exit code |
| `workspace` | `id` and `name` of the workspace, and `synthetic`, true for the demonstration. Null when none was opened |
| `data` | The answer, described below, or null |
| `notices` | What the operator should know, as sentences |
| `error` | null, or `message` and `hint` |

| Command | Keys of `data` |
|---|---|
| `doctor` | `versions`, `checks` |
| `interfaces` | `interfaces` |
| `workspace list` | `workspaces` |
| `workspace create`, `use`, `show`, `demo`, `restore` | `id`, `name`, `description`, `synthetic`, `path`, `database_bytes`, `devices`, `open_findings`, `vulnerabilities`, `snapshots`, `last_run`, `scope`, `settings` |
| `workspace scope` | `scope` |
| `workspace snmp list` | `accesses` |
| `workspace snmp add` | `access`, `permanent` |
| `workspace snmp remove` | `removed` |
| `workspace set` | `name`, `description`, `settings` |
| `workspace backup`, `export` | `file`, `bytes` |
| `workspace delete` | `id`, `name`, `trash` |
| `discover` | `plan`, `run`, `devices`, `new`, `missing`, `changes`, `findings`, `vulnerabilities`. With `--dry-run`, `plan` only |
| `inventory` | `search`, `total`, `devices`, or `services` with `--services` |
| `device show` | `device`, with the structure of the JSON export, `evidence` and `findings` |
| `device set`, `tag`, `untag`, `presence`, `merge`, `accept` | `device`, `findings`, `vulnerabilities` |
| `device split` | `device`, `findings`, `vulnerabilities`, `detached_from` |
| `device approve` | `approved`, `findings`, `vulnerabilities` |
| `device suggestions` | `suggestions` |
| `device dismiss` | `dismissed` |
| `topology show` | `nodes`, `links`, `notes`, `cable_unknown`, and `file` with `--output` |
| `topology link` | `declaration`, `from`, `to` |
| `topology unlink` | `removed` |
| `history` | `more`, `changes` |
| `compare` | `before`, `after`, `counts`, `devices`, `reached` |
| `runs list` | `runs` |
| `runs show`, `rename` | `run` |
| `findings` | `total`, `counts`, `vulnerabilities`, `reached`, `findings`. With an identifier, `findings` only |
| `policy list` | `policies` |
| `policy add`, `enable`, `check` | `policies`, `total`, `reached`, `findings` |
| `policy disable`, `remove` | `policies`, `findings`, `vulnerabilities` |
| `vulnerabilities status` | `published`, `age_days`, `path`, `feeds` |
| `vulnerabilities update`, `import` | `files`, `findings`, `vulnerabilities` |
| `vulnerabilities show` | `cve`, `findings` |
| `diagnostics list` | `symptoms`, `measurements` |
| `diagnostics` with a symptom | `diagnostic`, `symptom`, `target`, `verdict`, `conclusion`, `steps` |
| `diagnostics` with a measurement | `target`, `verdict`, `steps` |
| `diagnostics results` | `diagnostics`, or `diagnostic`, `at`, `symptom`, `target`, `verdict`, `conclusion`, `steps` with a number |
| `diagnostics reference` | `reference` |
| `report` | `file`, `bytes`, `kind`, `format`, `anonymous` |
| `export` | `file`, `bytes`, `format`, `search` |
| `import` | `imports` |

After a discovery, a decision or an import, `findings` and `vulnerabilities` hold numbers: `open`, `new` and
`resolved`. Everywhere else, `findings` is a list and `vulnerabilities` counts the possible ones. `counts` gives the
number of findings for each severity, without them.

| Object | Keys |
|---|---|
| Check of `doctor` | `id`, `title`, `state`, `result`, `fix`, `details` |
| Interface | `index`, `name`, `title`, `kind`, `up`, `mac`, `addresses`, `gateways`, `dns`, `mtu`, `speed_mbps` |
| Device in a list | `id`, `name`, `address`, `addresses`, `macs`, `type`, `type_level`, `vendor`, `card_vendor`, `model`, `system`, `presence`, `first_seen`, `last_seen`, `latency_ms`, `open_ports`, `tags`, `approved`, `risk`, `findings`, `vulnerabilities` |
| Service in a list | `device`, `address`, `name`, `port`, `protocol`, `state`, `service`, `software`, `product`, `version`, `encrypted`, `score`, `level`, `source`, `method`, `first_seen`, `last_seen` |
| Finding | `id`, `rule`, `kind`, `severity`, `score`, `level`, `status`, `title`, `device`, `service`, `subject`, `values`, `evidence`, `note`, `first_seen`, `last_seen` |
| Run | `id`, `kind`, `profile`, `status`, `label`, `started_at`, `finished_at`, `seconds`, `interface`, `vantage`, `targets`, `addresses_tested`, `hosts` |
| Plan | `profile`, `targets`, `addresses`, `excluded`, `names`, `interface`, `source`, `methods`, `native_tcp_ports`, `rate`, `workers`, `timeout_ms`, `seconds_for_discovery`, `seconds_at_most`, `commands`, `snmp`, `equipment`, `disruptive`, `restrictions` |
| SNMP access | `id`, `name`, `networks`, `version`, `user`, `auth`, `priv`, `context`, `port`, `weak`, `weakness`, `ready` |
| Device in a comparison | `id`, `name`, `address`, `status`, `presence`, `differences` |
| Step of a diagnostic | `id`, `title`, `verdict`, `result`, `evidence`, `hypothesis`, `next`, `fix`, `data` |
| Change | `id`, `at`, `run`, `device`, `name`, `kind`, `nature`, `subject`, `before`, `after`, `text` |

Identifiers, states, levels and severities are words that never change with the language. The titles and the sentences
follow `--lang`: do not compare them in a script. A list of targets is a list of ranges, with their first and last
address.

```console
$ ruxnetmap inventory type:printer --json --quiet
{
  "schema": 1,
  "generator": "Rux-NetMap 2.0.0rc1",
  "command": "inventory",
  "status": "ok",
  "exit_code": 0,
  "workspace": {
    "id": "office-298d",
    "name": "Office",
    "synthetic": false
  },
  "data": {
    "search": "type:printer",
    "total": 1,
    "devices": [
      {
        "id": "0e5ee002-7a05-59f4-afd8-e45ea04b392d",
        "name": "printer-2f.local",
        "address": "192.168.50.20",
        "addresses": [
          "192.168.50.20"
        ],
        "macs": [
          "3C:D9:2B:4C:41:42"
        ],
        "type": "printer",
        "type_level": "high",
        "vendor": "HP",
        "card_vendor": "Hewlett Packard",
        "model": "HP LaserJet Pro M404dn",
        "system": "",
        "presence": "observed",
        "first_seen": "2026-12-26T23:49:00.213Z",
        "last_seen": "2026-12-26T23:49:41.000Z",
        "latency_ms": 0.055,
        "open_ports": [
          "tcp/80",
          "tcp/515",
          "tcp/631",
          "tcp/9100"
        ],
        "tags": [],
        "approved": false,
        "risk": "low",
        "findings": {
          "low": 1
        },
        "vulnerabilities": 0
      }
    ]
  },
  "notices": [],
  "error": null
}
```

<h2 align="center">Files // Where the Data Lives</h2>

| System | Folder |
|---|---|
| Linux | `~/.local/share/RUX`, or `RUX` in the folder of `XDG_DATA_HOME` |
| Windows | `%LOCALAPPDATA%\RUX` |

`workspaces` holds one folder per workspace, `vulnerabilities.sqlite3` the public data shared by all of them, `trash`
the deleted workspaces and `logs/rux.log` the log. `RUX_HOME` replaces this folder. The passwords of the SNMP accounts
are never in these files.
