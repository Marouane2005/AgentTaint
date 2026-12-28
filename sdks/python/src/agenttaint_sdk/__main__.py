"""``agenttaint-sdk ARGS`` runs the gateway, ``agenttaint-sdk sandbox ARGS`` the sandbox."""

from __future__ import annotations

import os
import sys

from .programs import GATEWAY, SANDBOX, ProgramNotFound, find_program


def main() -> None:
    arguments = sys.argv[1:]
    name = GATEWAY
    if arguments[:1] == ["sandbox"]:
        name, arguments = SANDBOX, arguments[1:]
    try:
        program = find_program(name)
    except ProgramNotFound as error:
        sys.exit(f"agenttaint-sdk: {error}")
    # Replaces this process, so signals and pipes reach the program itself.
    os.execv(program, [program, *arguments])


if __name__ == "__main__":
    main()
