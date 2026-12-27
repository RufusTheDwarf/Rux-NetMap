<h1 align="center">Troubleshooting // From a Symptom to Its Cause</h1>

You choose what is happening. Rux-NetMap then carries out the checks of a technician in their order, stops where something
blocks, and says what it measured. It repairs nothing: every correction stays in your hands.

In the graphical interface, open **Diagnostics** or press Ctrl+D. In a terminal:

```bash
ruxnetmap diagnostics device nas-01.lan
```

<h2 align="center">Reading a Result // Observed, Supposed, To Do</h2>

Each step keeps what was seen apart from what it suggests:

| Part | Nature |
|---|---|
| Result and evidence | Observed: a measurement, an answer, a line of the system tables or of the inventory |
| Hypothesis | Supposed: the usual explanations of this result, never proven by the step itself |
| Next check | How to confirm or exclude the hypothesis |
| Possible fix | What usually corrects the problem, for you to decide |

| Verdict | Meaning |
|---|---|
| Works | The check succeeded |
| To check | Something is unusual, but does not explain a failure by itself |
| Problem | Something does not work |
| Undetermined | The check could not be done, or its result proves nothing. This is not a success |

The conclusion is the first problem in the order of the steps, because it usually explains the ones that follow. When a later
search finds where the device or the service went, the conclusion says both. When your question has its answer and something
else is only unusual, the conclusion gives the answer first, then the remark.

<h2 align="center">Symptoms // What Each Sequence Verifies</h2>

| Symptom | Command | Steps |
|---|---|---|
| Check the connection of this computer | `computer` | Interface, reference configuration, gateway, address conflict, DNS servers, errors of the card |
| The Internet does not work | `internet` | Interface, gateway, each DNS server, name of a test page, the page itself, then the packet size or the path. With a proxy: the way to the proxy, then the page through it |
| A device cannot be reached | `device` | Name, memory of the inventory, route, owner of the address or gateway, echo, then its known services or a few usual ports |
| Names are not resolved | `names` | Gateway, the name on each DNS server and in the programs of this computer, then the DNS servers themselves |
| The network is slow | `slow` | Speed, errors and use of the card, regularity of the gateway, DNS delay. With a target: its regularity, its path and the packet size |
| A device disappeared | `vanished` | The same way as for a device, and a search under another address |
| An application does not answer | `application` | The way to the device, the port, what the service says, its HTTP status, its certificate, the other addresses of its name, its latency |
| A service works on its device and not from the network | `remote` | The way to the device, then the port. For this computer: the loopback address compared with the addresses of the network |
| A certificate is refused | `certificate` | The way to the device, the port, then dates, names, issuer, algorithms and versions of TLS |
| An address is used twice | `duplicate` | Who answers for this address, or for the one of this computer, then the DHCP servers |
| Find the DHCP servers | `dhcp` | Who offers addresses, with which settings |

A target is a name, an address, `name:port`, `[address]:port` or the address of a web page. When a workspace is open, the alias
of a device or its hardware address works too, which helps when a device changed its address.

The checks go from the cable to the application, and each one decides whether the next one makes sense:

```mermaid
flowchart LR
  link[Interface and address] --> name[Name] --> route[Route]
  route -->|same network| owner[Who has the address] --> echo[Echo]
  route -->|other network| gateway[Gateway] --> echo
  owner -->|nobody| search[Search under another address]
  echo --> port[Port] -->|open| service[Service, certificate, latency]
  port -->|refused or silent| moved[Search on other ports, path]
```

<h2 align="center">Results That Surprise // How to Read Them</h2>

| What is displayed | What it means |
|---|---|
| The gateway is present, and does not answer echo requests | It answers the address resolution, so it is there. Many routers ignore echo requests. This is a success |
| The echo is undetermined, the port is open | The device filters echo requests. The open port is the proof that counts |
| Only the echo requests are refused | A router says that the device cannot be reached, and a port of this device opens. Many firewalls work like this |
| The device refuses the connection | It is on, and nothing listens on this port. Some firewalls refuse in the same way |
| The port does not answer | Something ignores the connection, usually a firewall. A silence never tells which one, nor whether the device is on |
| The port cannot be reached | Somebody sent an error message: a router, a firewall, or this computer because nobody has the address |
| This computer itself prevents the connection | Its own firewall refused before anything left, or its cable or its address has just changed |
| The owner of an address cannot be asked | The devices behind a VPN have no hardware address. The next steps tell whether the device answers |
| The port is open, nothing was sent to it on purpose | A printer prints whatever it receives (9100 to 9107), and an old controller can stop (102, 502, 2404, 20000, 44818) |
| The web server refuses its first page | The status is 403, 404 or another refusal. The application can be under another path. A request for a login is not a problem |
| The programs of this computer do not obtain the address of a name | The DNS servers know it, and the computer does not. Look at its cache and its name service, not at the servers |
| A DNS server does not know a public name that exists | Normal on an isolated network. Elsewhere, the server filters this name or lost its access to the Internet |
| The DNS servers ignore this check, but the names are resolved | The system uses encrypted DNS, another server or its cache |
| Every name of the domain gives this address | The zone has a wildcard record: a misspelled name would give the same address |
| Packets larger than a size disappear without a message | Small pages work, transfers stay blocked: typical of a VPN or of PPPoE behind a firewall that hides ICMP |
| Several DHCP servers | Two redundant servers are normal. The step compares their settings and never decides who is right |
| No DHCP server answered | Not a problem on a network with fixed addresses, so the verdict is undetermined. It is one when this computer has no address |
| This computer does not trust the issuer of the certificate | The opinion of the certificate store of this computer. Firefox, Java and the other computers have their own |

A certificate can be read on the services that begin in clear and encrypt on request: SMTP (25, 587), IMAP (143), POP3 (110),
FTP (21), LDAP (389), PostgreSQL (5432) and remote desktop (3389). The check stops before any login.

<h2 align="center">Reference // The Configuration When Everything Works</h2>

Record the settings of this computer on a good day. The next diagnostics say what is different: networks, gateways, DNS
servers, MTU, and speed of a cable link.

```bash
ruxnetmap diagnostics reference
```

The reference belongs to the workspace and to one network interface. Record it again after a planned change.

<h2 align="center">What Is Sent // Few Packets, Known Destinations</h2>

A diagnostic contacts three kinds of addresses: the ones of the configuration of this computer (its gateways, DNS servers and
proxy), the ones you name, and the ones it already knows inside the perimeter of the workspace. A name that leads outside the
perimeter stops the diagnostic. You can accept the destination for this diagnostic only, with `--outside` in a terminal or the
checkbox of the interface.

- The description of each symptom says what it sends before you start it. No step uses an account or changes a device.
- The Internet check requests one page: `www.msftconnecttest.com` on Windows, `connectivity-check.ubuntu.com` elsewhere, or the
  site chosen for the workspace. It then sends a few echo requests to the same site, to measure the packet size or the path.
- An internal name is never sent to a public DNS server, not even through the system. A name is internal when it has no
  domain, when a device of the inventory has it, or when it ends in `.local`, `.lan`, `.home`, `.home.arpa`, `.internal`,
  `.intranet`, `.corp`, `.private`, `.localdomain`, `.localhost` or `.test`. A name with a public suffix that is unknown to
  the inventory is considered as public. A private server, such as the one of a router, can forward what it does not know: it
  does the same for every program of this computer.
- To recognise invented answers and wildcard records, a DNS server is also asked about random names that begin with `rux-`.
- The DHCP check sends two discovery messages and never requests an address. No lease is used.
- The assistant neither uses nor keeps a password written in the address of a web page, nor what follows the name.
- Stopping a diagnostic keeps the steps already done. The results are kept in the workspace, and
  `ruxnetmap report support` writes a report for the person who will solve the problem.

<h2 align="center">Limits // What the Assistant Cannot Know</h2>

- **It sees from this computer only.** A firewall can treat another computer differently. Repeat the check from the place where
  the problem appears.
- **A firewall can answer in place of a device.** Some of them accept every connection, so an open port does not always prove
  that the service exists. The step that reads the answer of the service helps to see it.
- **A twin that is off is invisible.** An address used twice is only seen when both devices answer at that moment.
- **The memory of the inventory is as old as the last scan.** A service that moved or a device that changed its address is
  recognised better after a recent one.
- **A search is not a scan.** A vanished device is searched in the neighbour table of this computer, a moved service on a few
  usual ports. A discovery sees more.
- **Only the first page of a site is requested.** What follows the name in the address of a web page is ignored.
- **A conversation lasts 15 seconds at most.** A service that never ends its answer is cut, and the step says so. Stopping a
  diagnostic also ends the conversation in progress.
- **The packet size is measured with echo requests.** A device that limits their size below 1280 bytes gives an undetermined
  result.
- **The real throughput is not measured.** The assistant sees a full link, a slow negotiation, losses and delays. It never fills
  the line to measure it.
- **Automatic proxy scripts (PAC) and SOCKS proxies are not read.** On Linux, only the environment variables of the program are.
- **Certificates are read, not blamed.** A revocation is not verified, and the browsers have rules of their own.
- **Two devices can have the same name.** The assistant takes the one whose alias you chose, then the one seen last, and
  lists the others. Give an address to choose yourself.
- **DHCPv6 and router advertisements are not examined.** On an IPv6 network, the system itself refuses a duplicate address.

<h2 align="center">Operating Systems // Rights and Differences</h2>

| Function | Linux | Windows |
|---|---|---|
| Echo requests, path, packet size | Allowed by `net.ipv4.ping_group_range`, or with `CAP_NET_RAW`. Otherwise undetermined | No special right |
| Owner of an address | Direct request with `CAP_NET_RAW`. Otherwise the system verifies it, in less than ten seconds | Function of the system |
| Address used twice | With `CAP_NET_RAW`, both devices are seen. Otherwise undetermined | Undetermined: the system shows one answer |
| DHCP servers | Administrator rights, for the port 68. Also works before this computer has an address | The DHCP client of the system can keep the port 68 for itself |
| DNS servers | `systemd-resolved`, then `/etc/resolv.conf` | The ones of the chosen interface |
| Proxy | Environment variables | Settings of the system |

The sequences, including two DHCP servers and an address used twice, were run on Linux in the isolated laboratory of `lab/`.
**The Windows column was not run on Windows.** It follows the documentation of the system, and its data structures are covered
by tests. Verify it on your computers before you rely on it.
