#!/usr/bin/env python3
"""Print the environment that Restic needs for a repository of Hangar.

hangar-run --print-plan hides the values and the login in a URL. The restore check
of the NAS needs both, so this asks the functions that hangar-run itself uses. Each
entry ends with a NUL byte.

Restic repeats a URL that it cannot parse, with the password in it. So a URL is checked
here without showing it, and its login goes into the fields that Restic has for one.
"""

import json
import pathlib
import re
import runpy
import sys
import urllib.parse

# What the URL parser of Go accepts, or less. A query or a fragment has no meaning for
# Restic, and is where a password with an unescaped ? or # would end up.
ADDRESS = re.compile(
    r"(?P<scheme>(?i:https?)://)"
    r"(?:(?P<user>(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*)"
    r"(?P<password>:(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-Fa-f]{2})*)?@)?"
    r"(?P<place>(?:[A-Za-z0-9._\x80-\U0010ffff-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]*)?"
    r"(?:/(?:[^\x00-\x1f\x7f%?#]|%[0-9A-Fa-f]{2})*)?)"
)


def decoded(text: str) -> bytes:
    value = urllib.parse.unquote_to_bytes(text)
    if b"\0" in value:
        raise ValueError
    return value


def without_login(kind: str, reference: str) -> tuple[str, dict[str, bytes]]:
    """The reference with no login in it, and the login in the variables of Restic."""
    address = reference.removeprefix(kind + ":")
    if kind not in ("rest", "s3") or (kind == "s3" and "://" not in address):
        return reference, {}
    parts = ADDRESS.fullmatch(address)
    if not parts:
        raise ValueError
    login = {
        "RESTIC_REST_USERNAME": decoded(parts["user"] or ""),
        "RESTIC_REST_PASSWORD": decoded((parts["password"] or "")[1:]),
    }
    # Like Restic: a login in the URL counts, and not the fields beside it. S3 has none.
    given = kind == "rest" and (parts["user"] or parts["password"])
    return f"{kind}:{parts['scheme']}{parts['place']}", login if given else {}


def main() -> int:
    runner = runpy.run_path(str(pathlib.Path(__file__).with_name("hangar-run")))
    repository = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    environment = {name: value.encode() for name, value in runner["backend_env"](repository).items()}
    try:
        reference, login = without_login(repository.get("kind", "local"), runner["repo_url"](repository))
    except ValueError:
        # Never the address itself: the reason it is wrong is often the password in it.
        print(
            "The address of the repository is not a valid URL. Write special characters in a "
            "password as % and two digits, or use the fields for the sign-in.",
            file=sys.stderr,
        )
        return 1
    environment.update(login, RESTIC_REPOSITORY=reference.encode())
    for name, value in environment.items():
        sys.stdout.buffer.write(name.encode() + b"=" + value + b"\0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
