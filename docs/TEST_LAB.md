<h1 align="center">Test Lab // A Network That Cannot Escape</h1>

The laboratory is a small company network simulated on one Linux computer: fourteen devices, three segments, a router with a
firewall. It is used to test Rux-NetMap for real, with real packets, and to learn how to use it. Every device, name and serial
number is synthetic.

<h2 align="center">Isolation // Why It Is Safe</h2>

Each device lives in its own Linux network namespace. The namespaces are connected to each other by virtual cables and
bridges that exist only inside them. No interface of the laboratory is connected to your computer or to your network, so
nothing can leave it, and nothing can enter it from outside. The services are deliberately badly configured, but they only
answer inside the laboratory and contain no real vulnerable program.

<h2 align="center">Content // Devices and Prepared Problems</h2>

```mermaid
flowchart TB
  gw["gw-lab<br>router, firewall, DNS"]
  subgraph office [Office, 192.168.50.0/24]
    operator[operator .100]
    nas[nas-01 .10]
    printer[printer-2f .20]
    camera[cam-entrance .30]
    pc[pc-reception .41]
    pi[pi-meteo .52]
    silent[silent .66]
    twins[twin-a and twin-b .77]
  end
  subgraph servers [Servers, 192.168.60.0/24]
    web[web-01 .10]
    db[db-01 .20]
    switch[sw-core .2]
  end
  subgraph plant [Plant, 192.168.70.0/24]
    plc[plc-01 .5]
  end
  office --- gw
  gw --- servers
  gw -- refused by the firewall --- plant
```

| Device | What it demonstrates |
|---|---|
| `gw-lab` | Router with several addresses, obsolete SSH algorithms |
| `nas-01` | mDNS, UPnP and NetBIOS announcements, expired certificate, FTP |
| `cam-entrance` | Password page without encryption, DNS record that disagrees |
| `silent` | Answers address resolution and nothing else |
| `twin-a`, `twin-b` | Two computers with the same address |
| `web-01` | Certificate that expires in 12 days, distribution package |
| `db-01` | MySQL port filtered by the firewall, Redis |
| `sw-core` | Telnet, web administration, SNMP and LLDP |
| `plc-01` | Industrial controller protected by the firewall |

The complete description is in [`lab/devices.toml`](../lab/devices.toml). Add a device there to test another case.

<h2 align="center">Start // With Docker</h2>

This is the simplest way on Windows, macOS and Linux. The container has no network at all.

```bash
docker compose -f lab/compose.yaml run --rm lab
```

You are then on the workstation of the operator:

```bash
ruxnetmap workspace create "Lab" --scope 192.168.50.0/24 --scope 192.168.60.0/24
```

```bash
ruxnetmap discover 192.168.50.0/24 --profile quick
```

Type `exit` to stop and remove the laboratory. The workspaces stay in the Docker volume `lab-data`. To erase them too:

```bash
docker compose -f lab/compose.yaml down --volumes
```

The container needs the `privileged` option to create its own namespaces. It is the reason why it has no network interface.

<h2 align="center">Start // Directly on Linux</h2>

It needs root, `iproute2`, `nftables` and `openssl`. `lldpd`, `snmpd` and `iperf3` are optional.

```bash
sudo python3 lab/lab.py up
```

```bash
sudo python3 lab/lab.py run python3 -m ruxnetmap discover 192.168.50.0/24 --profile quick
```

```bash
sudo python3 lab/lab.py down
```

The last command stops every process of the laboratory and removes its namespaces. Nothing else is modified on the computer.

<h2 align="center">Tests // The Laboratory as a Proof</h2>

The tests marked `lab` run the command line against the laboratory. They verify, among other things, that a device outside
the perimeter receives no packet at all:

```bash
sudo python -m pytest -m lab
```

They are not part of the normal run, which needs neither root nor network.

<h2 align="center">Captures // A File to Practise On</h2>

[`lab/captures/office.pcap`](../lab/captures/office.pcap) contains five minutes of the demonstration network, seen from one port
of a switch. Every packet was built by [`lab/captures/make.py`](../lab/captures/make.py), without any content. It contains a link
that loses packets, DNS questions without answer, a filtered database, a printer that no longer exists and a Telnet session.

```bash
ruxnetmap capture analyse lab/captures/office.pcap --no-import
```

<h2 align="center">Without a Network // Demonstration Workspace</h2>

The command `ruxnetmap workspace demo` and the entry "Open the demonstration" of the interface create a workspace with 37
invented devices and their history. It is marked as synthetic everywhere and no scan can start from it.
