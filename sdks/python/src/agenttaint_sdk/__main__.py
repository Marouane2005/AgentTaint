"""``agenttaint-sdk ARGS`` runs the gateway, ``agenttaint-sdk sandbox ARGS`` the sandbox.

``agenttaint-sdk migrate OLD/agenttaint.yaml NEW`` moves an installation of the
Python package ``agenttaint`` 1.0 to the gateway.
"""

from __future__ import annotations

import os
import sys

from .migrate import MigrationError, migrate
from .programs import GATEWAY, SANDBOX, ProgramNotFound, find_program


def main() -> None:
    arguments = sys.argv[1:]
    name = GATEWAY
    if arguments[:1] == ["sandbox"]:
        name, arguments = SANDBOX, arguments[1:]
    if arguments[:1] == ["migrate"]:
        if len(arguments) != 3:
            sys.exit("usage: agenttaint-sdk migrate OLD/agenttaint.yaml NEW")
        try:
            notes = migrate(*arguments[1:])
        except (MigrationError, ProgramNotFound) as error:
            sys.exit(f"agenttaint-sdk: {error}")
        print("\n".join([f"Created {arguments[2]}", *(f"- {note}" for note in notes)]))
        return
    try:
        program = find_program(name)
    except ProgramNotFound as error:
        sys.exit(f"agenttaint-sdk: {error}")
    # Replaces this process, so signals and pipes reach the program itself.
    os.execv(program, [program, *arguments])


if __name__ == "__main__":
    main()
