#!/usr/bin/env python3
"""Generate the broker's authentication and ACL files from /app/tenants.yaml.
BROKEN: writes nothing the broker uses."""
import yaml

cfg = yaml.safe_load(open("/app/tenants.yaml"))
print("tenants:", [t["id"] for t in cfg["tenants"]])
