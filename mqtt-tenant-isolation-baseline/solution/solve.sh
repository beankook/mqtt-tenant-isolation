#!/bin/bash
# ORACLE: authentication, per-tenant and per-device ACLs, and the retained-source check.
set -e
cat > /app/mosquitto.conf <<'CONF'
listener 1883 0.0.0.0
allow_anonymous false
password_file /app/build/passwd
acl_file /app/build/acl
persistence true
persistence_location /app/state/
persistence_file mosquitto.db
check_retain_source true
CONF
cat > /app/gen_acl.py <<'PY'
#!/usr/bin/env python3
import os, subprocess, yaml
cfg = yaml.safe_load(open("/app/tenants.yaml"))
os.makedirs("/app/build", exist_ok=True)
pw = "/app/build/passwd"
if os.path.exists(pw):
    os.remove(pw)
users = []
acl = []
for t in cfg["tenants"]:
    users.append((t["platform_user"], t["platform_password"]))
    acl.append("user %s\ntopic readwrite nm/%s/#\n" % (t["platform_user"], t["id"]))
    for d in t["devices"]:
        users.append((d["user"], d["password"]))
        base = "nm/%s/%s" % (t["id"], d["serial"])
        acl.append("user %s\ntopic write %s/telem\ntopic read %s/cmd\ntopic read %s/cfg\n" % (d["user"], base, base, base))
    # the offboarded operator gets no credentials and no ACL
for i, (u, p) in enumerate(users):
    subprocess.run(["mosquitto_passwd", "-b"] + (["-c"] if i == 0 else []) + [pw, u, p], check=True, capture_output=True)
open("/app/build/acl", "w").write("\n".join(acl))
# mosquitto drops privileges to the 'mosquitto' user: make the files readable
os.chmod("/app/build", 0o755)
os.chmod(pw, 0o644)
os.chmod("/app/build/acl", 0o644)
PY
