#!/usr/bin/env python3
"""Look for known data on the raw disks of the NAS.

usage: ciphertext.py plant FOLDER RECORD
       ciphertext.py scan absent|present RECORD [--key FILE] DEVICE...

plant writes a file of random bytes to FOLDER, which no file system can
compress, and keeps what to look for in RECORD. RECORD must be in memory: on a
disk it would find itself. scan reads the devices below every file system.
"present" is the control: it shows that the scan finds data that is not encrypted.
"""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import sys

CHUNK = 8 << 20


def plant(folder: pathlib.Path, record: pathlib.Path) -> None:
    content = os.urandom(1 << 20)
    name = "nas-ciphertext-" + secrets.token_hex(16)
    with open(folder / name, "wb") as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())
    # Parts well inside a block, because a file system may split at its edges.
    needles = {f"content at {at}": content[at : at + 32].hex() for at in (1000, 400_000, 1_000_000)}
    record.write_text(json.dumps({"content": needles, "name": name.encode().hex()}))


def scan(device: str, needles: dict[str, bytes]) -> set[str]:
    found: set[str] = set()
    overlap = max(map(len, needles.values())) - 1
    zeros = bytes(CHUNK)
    tail = b""
    with open(device, "rb", buffering=0) as disk:
        while chunk := disk.read(CHUNK):
            if chunk == zeros[: len(chunk)]:
                tail = b""
                continue
            window = tail + chunk
            found.update(label for label, needle in needles.items() if label not in found and needle in window)
            tail = window[-overlap:]
    return found


def main(arguments: list[str]) -> int:
    match arguments:
        case ["plant", folder, record]:
            plant(pathlib.Path(folder), pathlib.Path(record))
            return 0
        case ["scan", ("absent" | "present") as expected, record, *devices]:
            known = json.loads(pathlib.Path(record).read_text())
            needles = {label: bytes.fromhex(value) for label, value in known["content"].items()}
            if expected == "absent":
                needles["file name"] = bytes.fromhex(known["name"])
            if devices[:1] == ["--key"]:
                key = pathlib.Path(devices[1]).read_text().strip()
                needles |= {"storage key": key.encode(), "storage key in binary": bytes.fromhex(key)}
                devices = devices[2:]
            if not devices:
                raise SystemExit("ciphertext.py: no device to scan")
            found = {device: scan(device, needles) for device in devices}
            for device, labels in found.items():
                print(f"{device}: {', '.join(sorted(labels)) or 'nothing readable'}")
            if expected == "absent":
                return int(any(found.values()))
            return int(set().union(*found.values()) != set(needles))
    raise SystemExit(__doc__)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
