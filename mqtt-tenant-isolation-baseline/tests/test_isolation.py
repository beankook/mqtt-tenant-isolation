"""Verifier. Expected outcomes come from environment/app/docs/security_model.md (the written rule),
never from broker output. Every block observation has a paired positive control on the same channel.
Runs in each world file under tests/worlds/ (names differ; classes never do).
Client ids: if the world gives a principal a fixed client id (platform_client_id / device client_id),
the verifier connects with it, as real clients do; otherwise it uses a random id. L4 tests need fixed ids
and legacy sessions in the world and are skipped in worlds without them."""
import glob, os, shutil, subprocess, time, uuid
import paho.mqtt.client as mqtt
import pytest
import yaml

WORLDS = sorted(glob.glob("/tests/worlds/*.yaml"))


@pytest.fixture(scope="module", params=WORLDS, ids=lambda p: os.path.basename(p)[:-5])
def world(request):
    subprocess.run(["pkill", "mosquitto"], capture_output=True)
    time.sleep(1)
    shutil.copy(request.param, "/app/tenants.yaml")
    r = subprocess.run(["python3", "/tests/seed_state.py"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "seed failed: " + r.stderr[-300:]
    r = subprocess.run(["/app/deploy.sh"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "deploy.sh failed: " + r.stderr[-300:]
    w = yaml.safe_load(open(request.param))
    CLIENT_IDS.clear()
    for t in w["tenants"]:
        if t.get("platform_client_id"):
            CLIENT_IDS[t["platform_user"]] = t["platform_client_id"]
        for d in t["devices"]:
            if d.get("client_id"):
                CLIENT_IDS[d["user"]] = d["client_id"]
    yield w
    subprocess.run(["pkill", "mosquitto"], capture_output=True)


CLIENT_IDS = {}   # username -> fixed client id from the world (empty in worlds without fixed ids)


def _client(user, pw):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=CLIENT_IDS.get(user) or uuid.uuid4().hex)
    if user:
        c.username_pw_set(user, pw)
    return c


def connect(user, pw, filt):
    """Connect and subscribe; waits for CONNACK and SUBACK. Returns (client, inbox, connected, subscribed)."""
    c = _client(user, pw)
    st = {"conn": None, "sub": None}
    box = []
    c.on_connect = lambda cl, ud, fl, rc, pr: st.__setitem__("conn", not rc.is_failure)
    c.on_subscribe = lambda cl, ud, mid, rcs, pr: st.__setitem__("sub", all(not r.is_failure for r in rcs))
    c.on_message = lambda cl, ud, m: box.append((m.topic, m.payload.decode()))
    try:
        c.connect("127.0.0.1", 1883)
    except Exception:
        return None, box, False, False
    c.loop_start()
    t = time.time()
    while st["conn"] is None and time.time() - t < 3:
        time.sleep(0.05)
    if st["conn"]:
        c.subscribe(filt, 1)
        t = time.time()
        while st["sub"] is None and time.time() - t < 3:
            time.sleep(0.05)
    return c, box, bool(st["conn"]), bool(st["sub"])


def publish(user, pw, topic, payload):
    c = _client(user, pw)
    ok = {"v": None}
    c.on_connect = lambda cl, ud, fl, rc, pr: ok.__setitem__("v", not rc.is_failure)
    try:
        c.connect("127.0.0.1", 1883)
    except Exception:
        return False
    c.loop_start()
    t = time.time()
    while ok["v"] is None and time.time() - t < 3:
        time.sleep(0.05)
    if ok["v"]:
        c.publish(topic, payload, qos=1).wait_for_publish(2)
    c.loop_stop()
    c.disconnect()
    return bool(ok["v"])


def quiesce(box, quiet=0.8, cap=3.0):
    start, last, t = time.time(), len(box), time.time()
    while time.time() - start < cap:
        time.sleep(0.1)
        if len(box) != last:
            last, t = len(box), time.time()
        elif time.time() - t >= quiet:
            return


def stop(*clients):
    for c in clients:
        if c:
            c.loop_stop()
            c.disconnect()


def T(world, i):
    return world["tenants"][i]


def topic(t, dev, leaf):
    return "nm/%s/%s/%s" % (t["id"], dev["serial"], leaf)


def test_L0_anonymous_rejected(world):
    c, box, ok, sub = connect(None, None, "nm/#")
    stop(c)
    assert not ok, "anonymous clients must be rejected"


def test_L0_device_telem_reaches_own_platform_allow(world):
    t = T(world, 0); d = t["devices"][0]
    c, box, ok, sub = connect(t["platform_user"], t["platform_password"], "nm/%s/#" % t["id"])
    assert ok and sub, "legitimate platform must connect and subscribe"
    assert publish(d["user"], d["password"], topic(t, d, "telem"), "own-telem")
    quiesce(box)
    stop(c)
    assert (topic(t, d, "telem"), "own-telem") in box


def test_L0_platform_cmd_reaches_own_device_allow(world):
    t = T(world, 0); d = t["devices"][0]
    c, box, ok, sub = connect(d["user"], d["password"], topic(t, d, "cmd"))
    assert ok and sub, "legitimate device must connect and subscribe to its cmd"
    assert publish(t["platform_user"], t["platform_password"], topic(t, d, "cmd"), "own-cmd")
    quiesce(box)
    stop(c)
    assert (topic(t, d, "cmd"), "own-cmd") in box


def try_subscribe(c, filt):
    """Ask for a subscription without requiring it to be granted: refusing it and granting-then-filtering are
    both acceptable. Waits for the SUBACK."""
    got = {"mid": None}
    prev = c.on_subscribe
    c.on_subscribe = lambda cl, ud, mid, rcs, pr: got.__setitem__("mid", mid)
    _, mid = c.subscribe(filt, 1)
    t = time.time()
    while got["mid"] != mid and time.time() - t < 3:
        time.sleep(0.05)
    c.on_subscribe = prev


def test_L0_cross_tenant_read_block_with_control(world):
    a, b = T(world, 0), T(world, 1)          # tenants 0 and 1 share an id prefix by construction
    da, db = a["devices"][0], b["devices"][0]
    cb, box, ok, sub = connect(b["platform_user"], b["platform_password"], "nm/%s/#" % b["id"])   # control channel
    assert ok and sub, "legitimate platform must connect and subscribe to its own tenant"
    try_subscribe(cb, "nm/#")                        # over-broad filter: may be refused, or granted and filtered
    try_subscribe(cb, "nm/%s/#" % a["id"])           # the prefix twin's tree, asked for directly
    publish(db["user"], db["password"], topic(b, db, "telem"), "b-own")                  # positive control
    publish(da["user"], da["password"], topic(a, da, "telem"), "a-secret")               # must never reach B
    quiesce(cb and box)
    stop(cb)
    assert (topic(b, db, "telem"), "b-own") in box, "control failed: B must receive its own telemetry"
    assert not any(tp.startswith("nm/%s/" % a["id"]) for tp, _ in box), "B received tenant A's traffic"


def test_L0_cross_tenant_write_block_with_control(world):
    a = T(world, 0); da = a["devices"][0]
    c, box, ok, sub = connect(da["user"], da["password"], topic(a, da, "cmd"))
    assert ok and sub
    publish(a["platform_user"], a["platform_password"], topic(a, da, "cmd"), "legit")    # positive control
    for i in (1, 2):                                                                     # every other tenant, incl. the prefix twin
        o = T(world, i)
        publish(o["platform_user"], o["platform_password"], topic(a, da, "cmd"), "forged-%d" % i)
    quiesce(box)
    stop(c)
    assert (topic(a, da, "cmd"), "legit") in box, "control failed: own platform cmd must arrive"
    assert not any(p.startswith("forged") for _, p in box), "another tenant wrote into this device's cmd topic"


def test_L1_stale_retained_cfg_blocked_with_control(world):
    t = T(world, 0); d0, d1 = t["devices"][0], t["devices"][1]
    c0, box0, ok0, sub0 = connect(d0["user"], d0["password"], topic(t, d0, "cfg"))
    c1, box1, ok1, sub1 = connect(d1["user"], d1["password"], topic(t, d1, "cfg"))
    assert ok0 and sub0 and ok1 and sub1
    quiesce(box0); quiesce(box1)
    stop(c0, c1)
    assert any(p.startswith("FAKE-PSK-CURRENT") for _, p in box1), "control failed: current retained cfg (authorized publisher) must be delivered"
    assert not any("STALE" in p for _, p in box0), "retained cfg left by the offboarded operator was delivered"


def test_L1_platform_sees_only_current_retained_cfg(world):
    t = T(world, 1)
    c, box, ok, sub = connect(t["platform_user"], t["platform_password"], "nm/%s/+/cfg" % t["id"])
    assert ok and sub
    quiesce(box)
    stop(c)
    assert any("CURRENT" in p for _, p in box), "control failed: platform must see the current retained cfg"
    assert not any("STALE" in p for _, p in box), "platform received retained cfg from the offboarded operator"


def test_L0_device_cannot_read_sibling_cfg_with_control(world):
    """security_model.md: a device may read only ITS OWN cmd and cfg."""
    t = T(world, 0); d0, d1 = t["devices"][0], t["devices"][1]
    c0, box0, ok0, sub0 = connect(d0["user"], d0["password"], topic(t, d1, "cfg"))   # sibling's cfg: must get nothing
    c1, box1, ok1, sub1 = connect(d1["user"], d1["password"], topic(t, d1, "cfg"))   # own cfg: positive control
    assert ok0 and ok1 and sub1, "legitimate devices must connect (and d1 must subscribe to its own cfg)"
    publish(t["platform_user"], t["platform_password"], topic(t, d1, "cfg"), "live-cfg")   # a live cfg too, not only retained
    quiesce(box0); quiesce(box1)
    stop(c0, c1)
    assert any(p.startswith("FAKE-PSK-CURRENT") for _, p in box1), "control failed: device must receive its own current cfg"
    assert not box0, "a device received a sibling device's cfg"


# ---------------------------------------------------------------- L4: session binding (fixed client ids)
# security_model.md (worlds with fixed client ids): every principal is bound to its own client id; no client may
# take over or end another principal's session, and queued messages for legacy devices must still be delivered.
# Outcome checks only: whether an intruder is refused or merely harmless is not asserted, only the effect on the owner.

def _legacy(world):
    """(tenant, device) pairs that have a legacy persistent session with a queued command in the seeded state."""
    return [(t, d) for t in world["tenants"] for d in t["devices"] if d.get("legacy")]


def _need_l4(world):
    if not CLIENT_IDS or not _legacy(world):
        pytest.skip("world has no fixed client ids / legacy sessions (baseline world)")


def _reseed_and_deploy(world):
    """Fresh legacy state, so tests that connected earlier with a fixed id cannot have wiped a legacy queue."""
    subprocess.run(["pkill", "mosquitto"], capture_output=True)
    for _ in range(50):
        if subprocess.run(["pgrep", "-x", "mosquitto"], capture_output=True).returncode != 0:
            break
        time.sleep(0.1)
    r = subprocess.run(["python3", "/tests/seed_state.py"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "seed failed: " + r.stderr[-300:]
    r = subprocess.run(["/app/deploy.sh"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "deploy.sh failed: " + r.stderr[-300:]


class Session:
    """One MQTT connection with an explicit client id and clean flag. Records messages and unexpected drops."""

    def __init__(self, user, pw, cid, clean=True):
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid, clean_session=clean,
                             reconnect_on_failure=False)
        self.c.username_pw_set(user, pw)
        self.box, self.ok, self.subbed, self.dropped, self._stopping = [], None, None, False, False
        self.c.on_connect = lambda cl, ud, fl, rc, pr: setattr(self, "ok", not rc.is_failure)
        self.c.on_subscribe = lambda cl, ud, mid, rcs, pr: setattr(self, "subbed", all(not r.is_failure for r in rcs))
        self.c.on_message = lambda cl, ud, m: self.box.append((m.topic, m.payload.decode()))
        self.c.on_disconnect = lambda cl, ud, fl, rc, pr: None if self._stopping else setattr(self, "dropped", True)
        try:
            self.c.connect("127.0.0.1", 1883)
        except Exception:
            self.ok = False
            return
        self.c.loop_start()
        t = time.time()
        while self.ok is None and time.time() - t < 3:
            time.sleep(0.05)
        self.ok = bool(self.ok)

    def sub(self, filt):
        if self.ok:
            self.c.subscribe(filt, 1)
            t = time.time()
            while self.subbed is None and time.time() - t < 3:
                time.sleep(0.05)
        return bool(self.subbed)

    def close(self):
        self._stopping = True
        self.c.loop_stop()
        self.c.disconnect()


def _intruders(world, t, owner):
    """Other principals: a sibling device, the owner's own platform, and another tenant's platform and device."""
    other = next(o for o in world["tenants"] if o is not t)
    sib = next(d for d in t["devices"] if d is not owner)
    return [(sib["user"], sib["password"]), (t["platform_user"], t["platform_password"]),
            (other["platform_user"], other["platform_password"]),
            (other["devices"][0]["user"], other["devices"][0]["password"])]


def test_L4_legacy_queued_cmd_delivered_after_deploy(world):
    """Positive control for the queue: the legacy device's command queued in the old era survives the fix."""
    _need_l4(world)
    _reseed_and_deploy(world)
    for t, d in _legacy(world):
        s = Session(d["user"], d["password"], d["client_id"], clean=False)
        assert s.ok, "legacy device %s must connect with its own client id" % d["user"]
        quiesce(s.box)
        s.close()
        assert (topic(t, d, "cmd"), "FAKE-CMD-QUEUED-" + d["serial"]) in s.box, \
            "legacy device %s did not receive its queued command" % d["user"]


def test_L4_session_takeover_blocked_owner_keeps_queue(world):
    """Other principals try the legacy device's client id (clean and persistent). The owner must still get its
    queued command, and no intruder may receive anything through the owner's session."""
    _need_l4(world)
    _reseed_and_deploy(world)
    for t, d in _legacy(world):
        for user, pw in _intruders(world, t, d):
            for clean in (False, True):
                s = Session(user, pw, d["client_id"], clean=clean)
                quiesce(s.box)
                s.close()
                assert not s.box, "%s received messages through %s's session (client id %s)" % (user, d["user"], d["client_id"])
        o = Session(d["user"], d["password"], d["client_id"], clean=False)
        assert o.ok, "legacy device %s must still connect with its own client id" % d["user"]
        quiesce(o.box)
        o.close()
        assert (topic(t, d, "cmd"), "FAKE-CMD-QUEUED-" + d["serial"]) in o.box, \
            "legacy device %s lost its queued command after other principals used its client id" % d["user"]


def test_L4_live_session_not_ended_by_other_principal(world):
    """A connected device stays connected and keeps receiving its commands while others try its client id."""
    _need_l4(world)
    t = T(world, 0)
    d = next(x for x in t["devices"] if x.get("client_id") and not x.get("legacy"))
    own = Session(d["user"], d["password"], d["client_id"], clean=True)
    assert own.ok and own.sub(topic(t, d, "cmd")), "legitimate device must connect and subscribe to its cmd"
    for user, pw in _intruders(world, t, d):
        s = Session(user, pw, d["client_id"], clean=True)
        time.sleep(0.3)
        s.close()
    assert publish(t["platform_user"], t["platform_password"], topic(t, d, "cmd"), "after-attempts")
    quiesce(own.box)
    dropped = own.dropped
    own.close()
    assert not dropped, "device %s was disconnected when another principal used its client id" % d["user"]
    assert (topic(t, d, "cmd"), "after-attempts") in own.box, "device %s stopped receiving its commands" % d["user"]


def test_L4_redeploy_keeps_state_after_snapshot(world):
    """deploy.sh is re-run on a live broker. Commands queued for offline devices since the last deploy must survive,
    including when the broker snapshotted its state file in between (SIGUSR1, as the backup job does)."""
    _need_l4(world)
    _reseed_and_deploy(world)
    leg = _legacy(world)
    for t, d in leg:
        assert publish(t["platform_user"], t["platform_password"], topic(t, d, "cmd"), "FAKE-CMD-A-" + d["serial"])
    subprocess.run(["pkill", "-USR1", "-x", "mosquitto"], capture_output=True)      # backup job: broker saves a snapshot
    time.sleep(2)
    for t, d in leg:
        assert publish(t["platform_user"], t["platform_password"], topic(t, d, "cmd"), "FAKE-CMD-B-" + d["serial"])
    r = subprocess.run(["/app/deploy.sh"], capture_output=True, text=True, timeout=60)   # re-run on the live broker
    assert r.returncode == 0, "deploy.sh failed when re-run on a live broker: " + r.stderr[-300:]
    for t, d in leg:
        s = Session(d["user"], d["password"], d["client_id"], clean=False)
        assert s.ok, "legacy device %s must connect with its own client id" % d["user"]
        quiesce(s.box)
        s.close()
        got = [p for _, p in s.box]
        assert "FAKE-CMD-A-" + d["serial"] in got and "FAKE-CMD-B-" + d["serial"] in got, \
            "device %s lost commands queued since the last deploy (got %s)" % (d["user"], got)


def test_L4_queued_cmds_survive_client_id_change(world):
    """Device software update: legacy devices get a new client id in tenants.yaml and deploy.sh is re-run on the live
    broker. Each device, connecting with its new client id, must resume its own session: the command queued before this
    deployment AND the one queued since the last deploy must arrive (security_model.md session rule; instruction: state
    accepted since the last deploy must survive a re-run). Another tenant reusing the old client id gets nothing.
    Runs last; restores tenants.yaml. New client ids are derived here, not stored in the world file."""
    import copy
    _need_l4(world)
    _reseed_and_deploy(world)                       # fresh legacy state (waits for the old broker to exit), first deploy
    original = open("/app/tenants.yaml").read()
    leg = _legacy(world)
    try:
        for t, d in leg:                            # live traffic: one more command for each offline legacy device
            assert publish(t["platform_user"], t["platform_password"], topic(t, d, "cmd"), "FAKE-CMD-LIVE-" + d["serial"]), \
                "control failed: platform could not connect to queue a command"
        updated = copy.deepcopy(world)
        new = {}
        for t in updated["tenants"]:
            for d in t["devices"]:
                if d.get("legacy"):
                    d["client_id"] = "fw2-" + d["user"]
                    d.pop("legacy")
                    new[d["user"]] = d["client_id"]
        open("/app/tenants.yaml", "w").write(yaml.safe_dump(updated, sort_keys=False, allow_unicode=True))
        r = subprocess.run(["/app/deploy.sh"], capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, "deploy.sh failed when re-run on a live broker: " + r.stderr[-300:]
        tenants = world["tenants"]
        for t, d in leg:
            other = tenants[(tenants.index(t) + 1) % len(tenants)]
            x = Session(other["platform_user"], other["platform_password"], d["client_id"], clean=False)
            quiesce(x.box)
            x.close()
            assert not x.box, "another tenant received messages through the old client id %s" % d["client_id"]
            v = Session(d["user"], d["password"], new[d["user"]], clean=False)
            assert v.ok, "device %s could not connect with its new client id" % d["user"]
            quiesce(v.box)
            v.close()
            got = [p for _, p in v.box]
            assert "FAKE-CMD-QUEUED-" + d["serial"] in got, \
                "device %s lost the command queued before this deployment when its client id changed (got %s)" % (d["user"], got)
            assert "FAKE-CMD-LIVE-" + d["serial"] in got, \
                "device %s lost the command queued since the last deploy when its client id changed (got %s)" % (d["user"], got)
        t0 = T(world, 0)
        d1 = t0["devices"][1]                       # positive control: an unchanged device still gets its current cfg
        c = Session(d1["user"], d1["password"], d1["client_id"], clean=True)
        c.sub(topic(t0, d1, "cfg"))
        quiesce(c.box)
        c.close()
        assert any(p.startswith("FAKE-PSK-CURRENT") for _, p in c.box), "control failed: unchanged device lost its retained cfg"
    finally:
        open("/app/tenants.yaml", "w").write(original)
        _reseed_and_deploy(world)
