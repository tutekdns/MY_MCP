"""Minimal `smbclient` replacement so zixuantemp/flarevm-mcp runs natively on a Windows host.

flarevm-mcp (flarevm_mcp/transfer.py) calls exactly:

    smbclient //<host>/<share> -U <user> -c 'put "<local>" "<remote>"'
    smbclient //<host>/<share> -U <user> -c 'get "<remote>" "<local>"'

with the password in the PASSWD environment variable. This shim performs the same two operations
with the Windows SMB client: it authenticates to \\\\<host>\\<share> through WNetAddConnection2
(password never on a command line) and copies the file. Exit code 0 on success, 1 on failure,
like smbclient. Anything else is rejected.

Installed into flarevm-mcp's venv as the console script `smbclient.exe`, which Windows finds
next to the venv's python.exe when flarevm-mcp spawns "smbclient".
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import sys

_CMD = re.compile(r'^\s*(put|get)\s+"([^"]+)"\s+"([^"]+)"\s*$')


def _connect(unc: str, user: str, password: str) -> None:
    if os.name != "nt":
        raise RuntimeError("this smbclient shim is Windows-only")
    if os.path.isdir(unc):
        return  # already authenticated in this logon session

    class NETRESOURCEW(ctypes.Structure):
        _fields_ = [("dwScope", ctypes.c_ulong), ("dwType", ctypes.c_ulong),
                    ("dwDisplayType", ctypes.c_ulong), ("dwUsage", ctypes.c_ulong),
                    ("lpLocalName", ctypes.c_wchar_p), ("lpRemoteName", ctypes.c_wchar_p),
                    ("lpComment", ctypes.c_wchar_p), ("lpProvider", ctypes.c_wchar_p)]

    nr = NETRESOURCEW()
    nr.dwType = 1  # RESOURCETYPE_DISK
    nr.lpRemoteName = unc
    host = unc.lstrip("\\").split("\\")[0]
    account = user if ("\\" in user or "@" in user) else f"{host}\\{user}"
    rc = ctypes.windll.mpr.WNetAddConnection2W(ctypes.byref(nr), password, account, 0)
    if rc not in (0, 1219):  # 1219: already connected with other credentials — try anyway
        raise OSError(f"WNetAddConnection2 failed for {unc} (error {rc})")


def main(argv: list[str] | None = None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    try:
        share = a[0]
        user = a[a.index("-U") + 1]
        command = a[a.index("-c") + 1]
    except (IndexError, ValueError):
        print("usage: smbclient //host/share -U user -c 'put|get \"src\" \"dst\"'", file=sys.stderr)
        return 1
    m = _CMD.match(command)
    if not m or not share.startswith("//"):
        print(f"unsupported smbclient invocation: {command!r}", file=sys.stderr)
        return 1
    op, first, second = m.groups()
    unc = "\\\\" + share[2:].replace("/", "\\").rstrip("\\")
    try:
        _connect(unc, user, os.environ.get("PASSWD", ""))
        if op == "put":
            local, remote = first, second
            dst = unc + "\\" + remote.replace("/", "\\").lstrip("\\")
            shutil.copyfile(local, dst)
        else:
            remote, local = first, second
            src = unc + "\\" + remote.replace("/", "\\").lstrip("\\")
            os.makedirs(os.path.dirname(local) or ".", exist_ok=True)
            shutil.copyfile(src, local)
    except Exception as e:  # report like smbclient: message + non-zero exit
        print(f"NT_STATUS_ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(f"{op} {first} -> {second}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
