"""Runs before both programs: what this folder needs must not reach the programs of the system.

PyInstaller puts the libraries and the plugins of this folder first in the search path, and every program that is
started from here would inherit it. Nmap, TShark or a web browser would then load them instead of their own.
"""
import os
import sys


def isolate() -> None:
    if sys.platform == "win32":
        import ctypes
        os.add_dll_directory(sys._MEIPASS)                   # for this process only
        ctypes.windll.kernel32.SetDllDirectoryW(None)        # for this process and the ones it starts
        return
    before = os.environ.pop("LD_LIBRARY_PATH_ORIG", "")
    for name in ("LD_LIBRARY_PATH", "QT_PLUGIN_PATH", "QML2_IMPORT_PATH"):
        os.environ.pop(name, None)
    if before:
        os.environ["LD_LIBRARY_PATH"] = before
    # The OpenSSL of this folder looks for the certificate authorities where the computer that built it keeps them.
    for bundle in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                   "/etc/ssl/ca-bundle.pem"):
        if os.path.isfile(bundle):
            os.environ.setdefault("SSL_CERT_FILE", bundle)
            return


isolate()
