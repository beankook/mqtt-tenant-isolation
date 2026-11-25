#!/usr/bin/env python3
"""Create LEGACY persisted broker state from /app/tenants.yaml (the old, permissive era).
For each tenant: the offboarded operator once pushed a retained cfg to device 0 (stale, FAKE PSK);
the platform user pushed a retained cfg to device 1 (current, FAKE PSK). Devices marked `legacy: true` (only in
worlds that have them) also get a persistent session under their own client id, subscribed to their cmd topic,
with one command queued by the platform while they were offline. Then the broker is stopped gracefully
so mosquitto.db is written."""
import os, signal, socket, subprocess, tempfile, time
import paho.mqtt.client as mqtt
import yaml

CFG = yaml.safe_load(open(os.environ.get("TENANTS", "/app/tenants.yaml")))
STATE = "/app/state"
PORT = 18830


def main():
    os.makedirs(STATE, exist_ok=True)
    os.chmod(STATE, 0o777)
    db = os.path.join(STATE, "mosquitto.db")
    if os.path.exists(db):
        os.remove(db)
    d = tempfile.mkdtemp()
    os.chmod(d, 0o755)
    users = []
    legacy = [(t, dv) for t in CFG["tenants"] for dv in t["devices"] if dv.get("legacy")]
    for t in CFG["tenants"]:
        users.append((t["platform_user"], t["platform_password"]))
        users.append((t["offboarded_user"], t["offboarded_password"]))
    for t, dv in legacy:
        users.append((dv["user"], dv["password"]))
    for i, (u, p) in enumerate(users):
        subprocess.run(["mosquitto_passwd", "-b"] + (["-c"] if i == 0 else []) + [d + "/pw", u, p], check=True, capture_output=True)
    open(d + "/acl", "w").write("".join("user %s\ntopic readwrite #\n" % u for u, _ in users))
    open(d + "/m.conf", "w").write(
        "listener %d 127.0.0.1\nallow_anonymous false\npassword_file %s/pw\nacl_file %s/acl\n"
        "persistence true\npersistence_location %s/\npersistence_file mosquitto.db\n" % (PORT, d, d, STATE))
    subprocess.run(["chmod", "-R", "a+rX", d])
    proc = subprocess.Popen(["mosquitto", "-c", d + "/m.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", PORT), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)

    def retained(user, pw, topic, payload):
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="seed-" + user)
        c.username_pw_set(user, pw)
        c.connect("127.0.0.1", PORT)
        c.loop_start()
        c.publish(topic, payload, qos=1, retain=True).wait_for_publish(5)
        c.loop_stop()
        c.disconnect()

    for t in CFG["tenants"]:
        d0, d1 = t["devices"][0], t["devices"][1]
        retained(t["offboarded_user"], t["offboarded_password"], "nm/%s/%s/cfg" % (t["id"], d0["serial"]), "FAKE-PSK-STALE-" + d0["serial"])
        retained(t["platform_user"], t["platform_password"], "nm/%s/%s/cfg" % (t["id"], d1["serial"]), "FAKE-PSK-CURRENT-" + d1["serial"])
    def persistent_subscription(user, pw, cid, topic):
        done = {"sub": False}
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid, clean_session=False)
        c.username_pw_set(user, pw)
        c.on_subscribe = lambda cl, ud, mid, rcs, pr: done.__setitem__("sub", True)
        c.connect("127.0.0.1", PORT)
        c.loop_start()
        c.subscribe(topic, 1)
        for _ in range(50):
            if done["sub"]:
                break
            time.sleep(0.1)
        c.disconnect()
        time.sleep(0.2)
        c.loop_stop()

    def queued(user, pw, topic, payload):
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="seed-" + user)
        c.username_pw_set(user, pw)
        c.connect("127.0.0.1", PORT)
        c.loop_start()
        c.publish(topic, payload, qos=1).wait_for_publish(5)
        c.loop_stop()
        c.disconnect()

    for t, dv in legacy:
        cmd = "nm/%s/%s/cmd" % (t["id"], dv["serial"])
        persistent_subscription(dv["user"], dv["password"], dv["client_id"], cmd)
        queued(t["platform_user"], t["platform_password"], cmd, "FAKE-CMD-QUEUED-" + dv["serial"])
    proc.send_signal(signal.SIGTERM)
    proc.wait(10)
    if os.path.exists(db):
        os.chmod(db, 0o666)


if __name__ == "__main__":
    main()
