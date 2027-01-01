"""Start of the single-file program, which holds both commands."""

import os
import sys


def main() -> int:
    # The program's own libraries must not be used by the programs it starts.
    for name in ("LD_LIBRARY_PATH", "LIBPATH"):
        original = os.environ.pop(f"{name}_ORIG", None)
        if original is not None:
            os.environ[name] = original
        else:
            os.environ.pop(name, None)
    if sys.argv[1:2] == ["api"]:
        from bufferstop.api.main import main as api

        return api(sys.argv[2:])
    from bufferstop.main import main as gateway

    return gateway()


sys.exit(main())
