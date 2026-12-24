"""NAS adapter for the upstream native blueprint importer.

Run only inside the packaged Authentik Django shell. Keep validation and
application in upstream transactions; never commit NAS state after a false
return or an exception. No extra worker or source patch is required.
"""

import os
import sys
from pathlib import Path


def apply_blueprint(path, tenants, importer_factory):
    content = Path(path).read_text(encoding="utf-8")
    applied = 0
    for tenant in tenants:
        with tenant:
            importer = importer_factory.from_string(content)
            valid, logs = importer.validate()
            if not valid:
                # Attributes can hold secrets, so only the messages are reported.
                events = "; ".join(str(getattr(log, "event", "")) for log in logs)
                raise RuntimeError(f"Authentik blueprint validation failed: {events}")
            if not importer.apply():
                raise RuntimeError("Authentik blueprint application failed")
            applied += 1
    if not applied:
        raise RuntimeError("No ready Authentik tenant")


def main():
    from authentik.blueprints.v1.importer import Importer
    from authentik.tenants.models import Tenant

    try:
        apply_blueprint(os.environ["NAS_AUTHENTIK_BLUEPRINT_PATH"], Tenant.objects.filter(ready=True), Importer)
    except Exception as exc:
        reason = f": {exc}" if type(exc) is RuntimeError else ""
        print(f"nas-authentik-blueprint: {type(exc).__name__}{reason}", file=sys.stderr)
        raise SystemExit(1) from exc
