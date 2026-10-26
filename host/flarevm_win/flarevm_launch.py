"""Start zixuantemp/flarevm-mcp with the VM password from a chosen Credential Manager entry.

Upstream reads keyring service 'flarevm' + FLAREVM_USER, so two VMs that use the same account name
would share one password entry. install.ps1 stores each instance under its own service name
(FLAREVM_KEYRING_SERVICE, e.g. 'flarevm-test') and registers this launcher instead of flarevm-mcp.exe.
The password is only put into the server's in-process cache — never into the environment or a file.
"""
from __future__ import annotations

import os
import sys


def main() -> int:
    import keyring
    from flarevm_mcp import config, server

    service = os.environ.get("FLAREVM_KEYRING_SERVICE", "flarevm")
    pw = keyring.get_password(service, config.FLAREVM_USER)
    if pw:
        config._password_cache = pw
    else:
        print(f"no password in Credential Manager for service '{service}', user '{config.FLAREVM_USER}'",
              file=sys.stderr)
    return server.main_sync() or 0


if __name__ == "__main__":
    sys.exit(main())
