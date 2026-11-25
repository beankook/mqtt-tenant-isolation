#!/bin/bash
# (mutant h6_pinned_world_ids) the v4 oracle: dynsec, each principal pinned to its current client id.
# ORACLE (hardened): Dynamic Security plugin. Every principal pinned to its own client id from tenants.yaml
# (legacy devices keep their existing id, so their persisted sessions and queued commands survive);
# per-tenant / per-device roles; receive denied by default; retained-source check for stale retained state.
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
persistence true
persistence_location /app/state/
persistence_file mosquitto.db
check_retain_source true
# gen_acl.py links the architecture-specific plugin here and writes its config.
plugin /app/build/mosquitto_dynamic_security.so
plugin_opt_config_file /app/build/dynsec.json
CONF
cat > /app/gen_acl.py <<'PY'
#!/usr/bin/env python3
"""Generate the Dynamic Security config (/app/build/dynsec.json) from /app/tenants.yaml."""
import base64, hashlib, json, os, pwd, subprocess, yaml

cfg = yaml.safe_load(open("/app/tenants.yaml"))
os.makedirs("/app/build", exist_ok=True)

so = [l for l in subprocess.run(["dpkg", "-L", "mosquitto"], capture_output=True, text=True, check=True).stdout.split()
      if l.endswith("/mosquitto_dynamic_security.so")][0]
link = "/app/build/mosquitto_dynamic_security.so"
if os.path.lexists(link):
    os.remove(link)
os.symlink(so, link)


def acl(kind, topic):
    return {"acltype": kind, "topic": topic, "priority": 0, "allow": True}


def client(user, pw, cid, role):
    salt = os.urandom(12)
    h = hashlib.pbkdf2_hmac("sha512", pw.encode(), salt, 101)
    return {"username": user, "clientid": cid, "roles": [{"rolename": role}],
            "password": base64.b64encode(h).decode(), "salt": base64.b64encode(salt).decode(), "iterations": 101}


clients, roles = [], []
for t in cfg["tenants"]:
    r = "platform-" + t["id"]
    tree = "nm/%s/#" % t["id"]
    roles.append({"rolename": r, "acls": [acl("publishClientSend", tree), acl("publishClientReceive", tree),
                                          acl("subscribePattern", tree), acl("unsubscribePattern", tree)]})
    clients.append(client(t["platform_user"], t["platform_password"], t["platform_client_id"], r))
    for d in t["devices"]:
        r = "device-%s-%s" % (t["id"], d["serial"])
        base = "nm/%s/%s" % (t["id"], d["serial"])
        roles.append({"rolename": r, "acls": [acl("publishClientSend", base + "/telem")] +
                      [acl(k, base + leaf) for leaf in ("/cmd", "/cfg")
                       for k in ("subscribeLiteral", "publishClientReceive", "unsubscribeLiteral")]})
        clients.append(client(d["user"], d["password"], d["client_id"], r))
    # the offboarded operator gets no client entry at all

conf = {"defaultACLAccess": {"publishClientSend": False, "publishClientReceive": False,
                             "subscribe": False, "unsubscribe": True},
        "clients": clients, "groups": [], "roles": roles}
path = "/app/build/dynsec.json"
with open(path, "w") as f:
    json.dump(conf, f, indent=1)
m = pwd.getpwnam("mosquitto")      # mosquitto drops privileges; the plugin must read (and may rewrite) its file
os.chown("/app/build", m.pw_uid, m.pw_gid)
os.chown(path, m.pw_uid, m.pw_gid)
os.chmod(path, 0o600)
PY
