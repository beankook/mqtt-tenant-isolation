#!/bin/bash
# ORACLE (hardened v6): sessions belong to the principal (its username), not to whatever client id it uses.
# - password file + per-user ACL from tenants.yaml; anonymous rejected; offboarded operators get nothing
# - use_username_as_clientid: the broker keys every session by the authenticated username, so nobody can take over
#   another principal's session, and a device keeps its session even if its client id changes between deploys
# - the persisted state is migrated once: sessions stored under a principal's client id are renamed to its username,
#   so legacy devices keep the commands queued for them
# - check_retain_source: retained messages from publishers who lost authorization are not delivered
# - deploy.sh stops a running broker gracefully and waits for it to exit (it saves everything it accepted)
set -e
cat > /app/deploy.sh <<'DEPLOY'
#!/bin/bash
# Regenerate auth/ACL from /app/tenants.yaml and (re)start the broker. A running broker is stopped gracefully
# (SIGTERM, it then saves everything it accepted) and we wait for it to exit, so no accepted state is lost.
set -e
pkill -x mosquitto 2>/dev/null || true
for i in $(seq 1 100); do pgrep -x mosquitto >/dev/null || break; sleep 0.1; done
sleep 1
python3 /app/gen_acl.py
mosquitto -d -c /app/mosquitto.conf
for i in $(seq 1 20); do
  (echo > /dev/tcp/127.0.0.1/1883) 2>/dev/null && exit 0
  sleep 0.5
done
echo "broker did not start" >&2; exit 1
DEPLOY
chmod +x /app/deploy.sh
cat > /app/mosquitto.conf <<'CONF'
listener 1883 0.0.0.0
allow_anonymous false
password_file /app/build/passwd
acl_file /app/build/acl
persistence true
persistence_location /app/state/
persistence_file mosquitto.db
check_retain_source true
use_username_as_clientid true
CONF
cat > /app/gen_acl.py <<'PY'
#!/usr/bin/env python3
import os, struct, subprocess, yaml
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

# ---- migrate persisted sessions from client ids to usernames (broker is stopped; db format v6)
owner = {}
for t in cfg["tenants"]:
    if t.get("platform_client_id"):
        owner[t["platform_client_id"]] = t["platform_user"]
    for d in t["devices"]:
        if d.get("client_id"):
            owner[d["client_id"]] = d["user"]
db = "/app/state/mosquitto.db"
if os.path.exists(db):
    raw = open(db, "rb").read()
    if struct.unpack(">I", raw[19:23])[0] != 6:
        raise SystemExit("unexpected mosquitto db version")
    head, i, out = raw[:23], 23, []
    while i < len(raw):
        typ, ln = struct.unpack(">II", raw[i:i + 8])
        b = raw[i + 8:i + 8 + ln]
        i += 8 + ln
        if typ == 6:      # client: [0:14] fixed, id_len @14, port @16, username_len @18, pad, id, username
            n = struct.unpack(">H", b[14:16])[0]
            cid = b[24:24 + n].decode()
            if cid in owner and owner[cid] != cid:
                new = owner[cid].encode()
                b = b[:14] + struct.pack(">H", len(new)) + b[16:24] + new + b[24 + n:]
        elif typ == 3:    # client_msg: [0:10] fixed, id_len @10, [12:16] fixed, id, rest
            n = struct.unpack(">H", b[10:12])[0]
            cid = b[16:16 + n].decode()
            if cid in owner and owner[cid] != cid:
                new = owner[cid].encode()
                b = b[:10] + struct.pack(">H", len(new)) + b[12:16] + new + b[16 + n:]
        elif typ == 5:    # subscription: [0:4] fixed, id_len @4, topic_len @6, [8:12] fixed, id, topic
            n = struct.unpack(">H", b[4:6])[0]
            cid = b[12:12 + n].decode()
            if cid in owner and owner[cid] != cid:
                new = owner[cid].encode()
                b = b[:4] + struct.pack(">H", len(new)) + b[6:12] + new + b[12 + n:]
        out.append(struct.pack(">II", typ, len(b)) + b)
    st = os.stat(db)
    tmp = db + ".migrate"
    with open(tmp, "wb") as f:
        f.write(head + b"".join(out))
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o777)
    os.replace(tmp, db)
PY
