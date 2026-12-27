Rux-NetMap
Discovers, documents, diagnoses and audits the networks you administer.

  ./rux-netmap       the interface
  ./ruxnetmap        the command line: ./ruxnetmap --help
  ./install.sh       adds the program to the menu of this user, without administrator rights

Keep the folder _internal next to the programs. They need a 64-bit Linux (x86_64) with glibc @GLIBC@ or later. The
interface and the PDF reports also use the graphical libraries that every desktop provides: libEGL, libGL and libxcb.
Nmap is not included. With it, a discovery identifies versions and systems: install the package nmap of your system.

Your workspaces are in the folder ~/.local/share/RUX. The variable RUX_HOME chooses another folder, for example on a
USB drive.

Only scan the networks that you are authorised to scan.

LICENSE                   licence of Rux-NetMap (MIT)
THIRD_PARTY_NOTICES.md    the components of this folder, and how to replace the Qt libraries
licenses                  the licence of each component

Documentation: https://github.com/RufusTheDwarf/Rux-NetMap
