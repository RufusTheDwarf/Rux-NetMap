<h1 align="center">Installation // Windows and Linux</h1>

Rux-NetMap is installed for one user, without administrator rights. It adds no driver, no service and no automatic start.
Nothing is sent to anybody during the installation.

| File | For | Needs |
|---|---|---|
| `Rux-NetMap-VERSION-windows-x64-setup.exe` | Windows, with the Start menu | Windows 11, or Windows 10 version 1809 or later, 64-bit |
| `Rux-NetMap-VERSION-windows-x64.zip` | Windows, without installation | The same |
| `Rux-NetMap-VERSION-linux-x86_64.tar.xz` | Linux, without Python | glibc 2.38 or later, as in Ubuntu 24.04, Debian 13 or Fedora 39 |
| `rux_netmap-VERSION-py3-none-any.whl` | Windows or Linux, with Python | Python 3.11 to 3.14 |

The files are on the [releases page](https://github.com/RufusTheDwarf/Rux-NetMap/releases) once a version is published.
To make them yourself, see [PACKAGING.md](PACKAGING.md).

<h2 align="center">Verification // Before the First Start</h2>

Download the file `SHA256SUMS` of your system with the package. Both sums must be identical.

```powershell
Get-FileHash .\Rux-NetMap-VERSION-windows-x64-setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS-windows-x64.txt
```

```bash
sha256sum --check --ignore-missing SHA256SUMS-linux-x86_64.txt
```

The file `.cdx.json` lists every component of the package with its version and its licence, in the CycloneDX format. The
file `.provenance.json` gives the commit, the tools and the date of the build.

<h2 align="center">Windows // Installer or Folder</h2>

**Installer.** Open `Rux-NetMap-VERSION-windows-x64-setup.exe`. The program goes to `%LOCALAPPDATA%\Programs\Rux-NetMap`,
and the Start menu receives two entries: the interface, and a terminal ready for the command line. A desktop icon is
optional. To remove everything, use the settings of Windows, Installed apps.

**Folder.** Extract the ZIP file completely, then open `Rux-NetMap.exe`. The folder `_internal` must stay next to it. For the
command line, open a terminal in the folder:

```powershell
.\ruxnetmap.exe doctor
```

### What Windows Displays

The programs do not carry a digital signature unless the release page says so. Windows then warns about every download that
few people have opened before. This is not a detection of malicious code.

| Message | Reason | What to do |
|---|---|---|
| "Windows protected your PC", unknown publisher | SmartScreen does not know this file yet | Compare the SHA-256 sum. If it is right, choose **More info**, then **Run anyway** |
| The same message without "Run anyway" | A policy of your company | Ask the administrator of the computer |
| Smart App Control blocked an app | When this protection of Windows 11 is on, it blocks unknown programs without signature | Use the program on another computer. Do not turn the protection off: its settings cannot turn it on again |

To see whether a file is signed: `Get-AuthenticodeSignature .\Rux-NetMap.exe`.

<h2 align="center">Linux // Archive or Package</h2>

```bash
tar --extract --file Rux-NetMap-VERSION-linux-x86_64.tar.xz
cd Rux-NetMap-VERSION-linux-x86_64
./rux-netmap
```

`./install.sh` copies the folder to `~/.local/lib/rux-netmap`, adds the interface to the menu, and puts the commands
`rux-netmap` and `ruxnetmap` in `~/.local/bin`. `./install.sh --remove` removes all of it and keeps your workspaces.

The archive contains Python, Qt and their libraries. It uses the graphical libraries of the system: `libEGL`, `libGL` and
`libxcb`. Every desktop has them. On a server without a screen, only the PDF reports need them (`libegl1` and `libgl1` on
Debian and Ubuntu).

<h2 align="center">Python // The Wheel</h2>

```bash
python -m venv rux
rux/bin/pip install "rux_netmap-VERSION-py3-none-any.whl[all]"
rux/bin/ruxnetmap doctor
```

On Windows the programs are in `rux\Scripts`. The extras are optional: the command line only needs Python.

| Extra | Adds |
|---|---|
| `gui` | The interface and the PDF reports (PySide6) |
| `snmp` | SNMPv3 readings, and the credential store of the system (pysnmp, cryptography, keyring) |
| `all` | Both |

<h2 align="center">Other Programs // Optional, Installed by You</h2>

Rux-NetMap works alone. With these programs it does more. It finds them by itself, and never installs or downloads them.

| Program | What it adds | Where to take it |
|---|---|---|
| Nmap 7.80 or later | Versions, systems, UDP ports, reviewed scripts | [nmap.org](https://nmap.org/download.html), or the package `nmap` |
| Npcap (Windows) | Raw packets for Nmap and captures. The installer of Nmap contains it | [npcap.com](https://npcap.com) |
| TShark and dumpcap | Live captures | [wireshark.org](https://www.wireshark.org/download.html), or the package `tshark` |
| iPerf3 | Throughput between two computers | The package `iperf3`, or the site of the project |

`ruxnetmap doctor` says what was found, what is limited, and how to correct it. It changes nothing and sends nothing.

<h2 align="center">Data // Where Your Workspaces Are</h2>

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\RUX` |
| Linux | `~/.local/share/RUX`, or `$XDG_DATA_HOME/RUX` |

The variable `RUX_HOME` chooses another folder. To carry the program and its data together, put this file next to
`Rux-NetMap.exe` and start it:

```bat
@set "RUX_HOME=%~dp0data"
@start "" "%~dp0Rux-NetMap.exe"
```

An inventory describes the weak points of a network. Encrypt the disk or the USB drive that holds it.

<h2 align="center">Update // Versions Before and After</h2>

**From a version 2.** Install the new version over the old one, or replace the whole folder. Do not mix the files of two
versions. The workspaces are kept, and a backup is made before a change of their format.

**From a version 1.** Version 2 is another program with the same name. It does not touch the data of version 1 and can
read them. Create a workspace with your network, then import the memory of version 1 and the reports that you kept:

```powershell
.\ruxnetmap.exe workspace create Office --scope 192.168.1.0/24
.\ruxnetmap.exe import "$env:LOCALAPPDATA\RUX\inventory.sqlite3" report.json
```

`RUX.exe` can then be deleted.

<h2 align="center">Removal // What Stays</h2>

Neither the removal nor an update erases your workspaces, reports and logs. When you no longer need them, delete the folder
of the table above. Passwords that you saved are in the credential store of the system, under names that start with
`Rux-NetMap`: the Credential Manager of Windows, or the application of your desktop such as Passwords and Keys.
