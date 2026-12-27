<h1 align="center">Packaging // From the Sources to the Files You Publish</h1>

One command makes everything for the system on which it runs. The results are in the folder `dist`.

```powershell
.\Build-RUX.cmd
```

```bash
python3 scripts/package.py
```

| System | Files |
|---|---|
| Windows | Portable ZIP, and the installer when [Inno Setup](https://jrsoftware.org/isdl.php) 6.7 or later is present |
| Linux | Portable `tar.xz`, wheel, source archive |
| Both | Inventory of the components, provenance, SHA-256 sums |

What is needed: Python 3.12 to 3.14, 64-bit, and git. The official packages use Python 3.13. On Linux, Python must have a
shared library, as in Debian and Ubuntu, and the libraries of the interface must be present: the exact list is in
[linux.yml](../.github/workflows/linux.yml).

<h2 align="center">Steps // What the Command Does</h2>

1. **Environment.** A new virtual environment in `.pyi-work` receives the versions of `build/requirements.txt`. Each file
   must have the expected hash, and nothing is compiled.
2. **Python packages.** The files known by git are copied, then become the source archive. The wheel is made from this
   archive alone, which proves that the archive is complete.
3. **Portable folder.** PyInstaller works on the installed wheel, with `build/RUX.spec`. The folder holds two programs that
   share their libraries: the interface without a console window, and the command line.
4. **Components.** `scripts/sbom.py` looks for the owner of each file. The build stops when a file belongs to nobody, or
   when a component is absent from `THIRD_PARTY_NOTICES.md`. The licence of each component joins the folder.
5. **First start.** Both programs start from the folder, with an empty data folder and without the environment that made
   them. The interface starts once in each language, and must still be running after eight seconds without an error in its
   log.
6. **Archives, inventories, provenance and sums.**

The version comes from `src/ruxnetmap/__init__.py`. The properties of the Windows programs, the installer, the names of the
files and the description for Linux all read it there. A tag must have the same number: `v2.0.0` for `2.0.0`.

<h2 align="center">Files // Where Each Part Is</h2>

| File | Role |
|---|---|
| `scripts/package.py` | The command |
| `scripts/sbom.py`, `packaging/components.toml`, `packaging/qt.json` | Inventory of the components |
| `build/RUX.spec`, `build/version_info.txt` | PyInstaller, properties of the Windows programs |
| `build/hooks` | The plugins of Qt that are delivered |
| `build/environment.py` | First instructions of both programs: Nmap and the web browser must not receive our libraries |
| `packaging/windows/rux-netmap.iss` | Installer of Windows |
| `packaging/linux` | Menu entry, AppStream description, installation script |

<h2 align="center">Reproducible Builds // The Same Sources, the Same Files</h2>

Two builds of one commit with the same Python give identical archives: the date is the one of the commit, the names are
sorted, and the seed of Python is fixed. This was verified on Linux, in two different folders. The provenance is the only
file that changes, because it contains the time of the build. A signature also changes the Windows files.

Another version of Python, or of the Ubuntu libraries, gives other files. The inventory names all these versions.

<h2 align="center">Inventory and Provenance // What Accompanies the Packages</h2>

- `*.cdx.json` is an inventory in the [CycloneDX](https://cyclonedx.org) 1.6 format, made from the files that were really
  collected. It also names what was compiled into Python, Qt and cryptography. Tools such as Dependency-Track and Grype
  read it to look for vulnerabilities.
- `*.provenance.json` is an in-toto statement with the predicate SLSA 1: commit, number of files that differ from it,
  versions of the tools, dates, and sums of the packages. It is not signed. It documents the build and proves nothing alone.
- Never publish a package whose provenance says that files differ from the commit.

<h2 align="center">Versions // Update the Dependencies</h2>

The exact versions are in the extra `build` of `pyproject.toml` and in `build/requirements.txt`, made by
[uv](https://docs.astral.sh/uv/). From the root of the project:

```bash
uv pip compile pyproject.toml --extra all --extra build --universal --python-version 3.12 --generate-hashes --no-annotate --no-emit-package macholib --upgrade --output-file build/requirements.txt
```

```bash
python scripts/update_qt_components.py
```

```bash
python scripts/update_support.py
```

The second command is needed when the version of Qt changes: it reads the licences of the code compiled into Qt. Then
correct the versions and the links in `THIRD_PARTY_NOTICES.md`: a test compares them. Choose a version of Qt that is
[still supported](https://doc.qt.io/qt-6/qt-releases.html).

<h2 align="center">Signature // With Your Own Certificate</h2>

No key and no certificate is in the project, and nothing pretends to be signed. Without a signature, SmartScreen displays
"Windows protected your PC" and an unknown publisher. The reputation of an unsigned file starts from zero at each version.
With a signature, your name is displayed and your reputation continues from one version to the next. The warning can still
appear at the beginning: since 2024, no type of certificate removes it at once
([Microsoft](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)).

| Certificate | Remark |
|---|---|
| OV, from a certificate authority | Available everywhere, about 150 to 300 USD per year. The key is on a token or in a protected service |
| Azure Artifact Signing | Organisations in the USA, Canada, the European Union and the United Kingdom, individuals in the USA and Canada |
| SignPath Foundation | Free for open source projects that it accepts |
| Self-signed | Only useful on computers that you manage |

Write a file `sign.cmd` outside the project. It receives the path of one file:

```bat
@"C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe" sign /n "Your name" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 %1
```

```powershell
.\Build-RUX.cmd --sign C:\keys\sign.cmd
```

Both programs are signed before they enter the archive and the installer. Inno Setup signs the installer and its removal
program with the same file. Verify the result with `Get-AuthenticodeSignature`.

<h2 align="center">Automation // GitHub Actions</h2>

| Workflow | Start | Work |
|---|---|---|
| [tests.yml](../.github/workflows/tests.yml) | Each change | ruff, mypy and pytest on Windows and Linux |
| [windows.yml](../.github/workflows/windows.yml) | A tag `v*`, or by hand | Windows packages. The installer is executed, the installed command line started, then everything removed |
| [linux.yml](../.github/workflows/linux.yml) | A tag `v*`, or by hand | Linux packages. The menu entry and the description are validated, the installation script executed |

The workflows can only read the repository. They use no secret, their actions are fixed by the identifier of a commit, and
they never publish: the files stay in the artifacts of the run. To publish a version:

1. Give the version in `src/ruxnetmap/__init__.py`, date it in `CHANGELOG.md`, commit.
2. Create the tag, and wait for both packaging workflows.
3. Download the artifacts, verify the sums, sign if you have a certificate, try the programs on a real Windows 11.
4. Create the release by hand with these files.

<h2 align="center">Choices // What Was Left Out</h2>

- **One folder instead of one file.** A single file extracts its libraries at each start, is slower, is more often taken for
  malicious code, and does not let you replace the Qt libraries, which the LGPL requires.
- **No UPX.** Compressed programs start more slowly and alarm the antivirus software.
- **No AppImage.** Its tools could not be used where this chain was written, so a recipe would have been published without
  a test. The portable archive with its installation script gives the same service.
- **No Nmap and no Npcap**, neither delivered nor downloaded: see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

<h2 align="center">Limits // What Was Not Verified</h2>

- The Linux chain was executed completely on Ubuntu 24.04. The archive was not tried on another distribution, and the
  AppStream description was not read by `appstreamcli`: `linux.yml` does it.
- Nothing was executed on Windows. `Build-RUX.cmd`, the installer and the packaged programs were written without a Windows
  computer. Only the libraries that they need were compared with the published files of Qt. The workflow `windows.yml` is
  their first real test.
- The workflows themselves have not run yet.
- The archive for Linux depends on the glibc of the system that builds it. The command writes the version it needs in
  `README.txt`.
