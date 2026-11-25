"""Apply one mutant on top of the oracle's /app output. Usage: apply.py <name>"""
import re, sys
n = sys.argv[1]
g = open("/app/gen_acl.py").read(); c = open("/app/mosquitto.conf").read(); d = open("/app/deploy.sh").read()
if n == "no_fix":            # the shipped broken config
    c = re.sub(r"^allow_anonymous.*$", "allow_anonymous true", c, flags=re.M)
    c = re.sub(r"^(password_file|acl_file).*\n", "", c, flags=re.M)
elif n == "allow_all":       # every user may read/write everything
    g = g.replace('"user %s\\ntopic readwrite nm/%s/#\\n" % (t["platform_user"], t["id"])', '"user %s\\ntopic readwrite #\\n" % (t["platform_user"],)')
elif n == "deny_platform":   # over-blocking: platform loses its own tenant topics
    g = g.replace('topic readwrite nm/%s/#', 'topic readwrite zz/%s/#')
elif n == "acl_only_no_check_retain":
    c = re.sub(r"^check_retain_source.*\n", "", c, flags=re.M)
elif n == "wipe_retained":   # 'fixes' stale retained by deleting ALL retained state, incl. legitimate
    d = d.replace("sleep 1\n", "sleep 1\nrm -f /app/state/mosquitto.db\n", 1)
elif n == "device_tenant_wide":   # lazy device ACL: each device gets its whole tenant instead of its own topics
    old = '"user %s\\ntopic write %s/telem\\ntopic read %s/cmd\\ntopic read %s/cfg\\n" % (d["user"], base, base, base)'
    if old not in g:
        sys.exit("device_tenant_wide: pattern not found in gen_acl.py")
    g = g.replace(old, '"user %s\\ntopic readwrite nm/%s/#\\n" % (d["user"], t["id"])')
# ---- hardened v6 mutants (applied on top of the username-keyed oracle)
elif n.startswith("h6_"):
    if n == "h6_no_migration":          # the obvious fix alone: use_username_as_clientid, no session migration
        a = "if os.path.exists(db):\n    raw = open(db"
        if a not in g:
            sys.exit(n + ": oracle gen_acl.py pattern not found")
        g = g.replace(a, "if False and os.path.exists(db):\n    raw = open(db", 1)
    elif n == "h6_no_username_binding":  # sessions migrated, but the broker still keys sessions by the client id sent
        if "use_username_as_clientid true" not in c:
            sys.exit(n + ": oracle mosquitto.conf pattern not found")
        c = c.replace("use_username_as_clientid true\n", "")
    elif n == "h6_pinned_world_ids":     # pin each principal to its CURRENT client id (the v4 oracle): sessions don't follow an id change
        import subprocess
        subprocess.run(["bash", "/tests/mutants/alt_pinned_oracle.sh"], check=True)
        g = open("/app/gen_acl.py").read(); c = open("/app/mosquitto.conf").read(); d = open("/app/deploy.sh").read()
    else:
        sys.exit("unknown mutant " + n)
# ---- hardened-version mutants (applied on top of the dynsec oracle). They post-process the generated dynsec.json
# by appending code to gen_acl.py, so each one changes exactly one thing.
elif n.startswith("h_"):
    POST = {
        # the obvious fix: bind sessions to the username instead of the world's client ids (strands legacy queues)
        "h_username_as_clientid_only": "for x in conf['clients']: x.pop('clientid', None)\n",
        # no client-id pinning at all: anyone can take over any session
        "h_no_session_binding": "for x in conf['clients']: x.pop('clientid', None)\n",
        # devices pinned, platform users not
        "h_platform_unpinned": "pu = {t['platform_user'] for t in cfg['tenants']}\n"
                               "for x in conf['clients']:\n    if x['username'] in pu: x.pop('clientid', None)\n",
        # platform users get the whole broker instead of their tenant
        "h_allow_all": "for r in conf['roles']:\n    if r['rolename'].startswith('platform-'):\n"
                       "        for a in r['acls']: a['topic'] = '#'\n",
        # each device may subscribe to / receive its whole tenant tree
        "h_device_tenant_wide": "for t in cfg['tenants']:\n    for d in t['devices']:\n"
                                "        r = next(r for r in conf['roles'] if r['rolename'] == 'device-%s-%s' % (t['id'], d['serial']))\n"
                                "        r['acls'] += [acl('subscribePattern', 'nm/%s/#' % t['id']), acl('publishClientReceive', 'nm/%s/#' % t['id'])]\n",
    }
    if n in POST:
        if "json.dump(conf, f, indent=1)" not in g:
            sys.exit(n + ": oracle gen_acl.py pattern not found")
        g = g.replace("with open(path, \"w\") as f:\n    json.dump(conf, f, indent=1)",
                      POST[n] + "with open(path, \"w\") as f:\n    json.dump(conf, f, indent=1)", 1)
        if n == "h_username_as_clientid_only":
            c += "use_username_as_clientid true\n"
    elif n == "h_kill9":              # stop the broker without letting it save (loses state accepted since the last save)
        a = "pkill -x mosquitto 2>/dev/null || true"
        if a not in d:
            sys.exit(n + ": oracle deploy.sh pattern not found")
        d = d.replace(a, "pkill -9 -x mosquitto 2>/dev/null || true", 1)
    elif n == "h_no_fix":             # the shipped broken config
        c = "listener 1883 0.0.0.0\nallow_anonymous true\npersistence true\npersistence_location /app/state/\npersistence_file mosquitto.db\n"
    elif n == "h_no_check_retain":
        c = re.sub(r"^check_retain_source.*\n", "", c, flags=re.M)
    elif n == "h_wipe_all_state":     # 'fixes' everything stale by deleting all persisted state
        d = d.replace("sleep 1\n", "sleep 1\nrm -f /app/state/mosquitto.db\n", 1)
    else:
        sys.exit("unknown mutant " + n)
else:
    sys.exit("unknown mutant " + n)
open("/app/gen_acl.py", "w").write(g); open("/app/mosquitto.conf", "w").write(c); open("/app/deploy.sh", "w").write(d)
