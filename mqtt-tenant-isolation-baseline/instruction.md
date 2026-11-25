Objective: Fix the broker deployment so tenants stay isolated, including through stored and delayed state, while legitimate traffic keeps working.

A device-management platform runs one Mosquitto broker for several tenants. The world is described in `/app/tenants.yaml`: each tenant has a platform user, devices (each with its own user), and an offboarded operator account that was removed from the company but still left data behind. The broker keeps persisted state in `/app/state/`, which already holds data created under the previous, permissive configuration.

Normative rules and the topic layout are in `/app/docs/security_model.md`. Read it first.

Files you may edit: `/app/mosquitto.conf`, `/app/gen_acl.py`, `/app/deploy.sh`. The entry point is `/app/deploy.sh`; it must regenerate the broker's authentication and ACL files from `/app/tenants.yaml` and (re)start the broker while keeping the persisted state in `/app/state/` that legitimately belongs to the platform. `/app/deploy.sh` may generate files under `/app/build/`. Do not edit `/app/tenants.yaml`, the files under `/app/legacy/`, or any tests.

Judging: the verifier rebuilds the world with different tenant and device names, recreates legacy persisted state, runs your `/app/deploy.sh`, then connects as each kind of client against the live broker. It checks that forbidden flows are blocked and that legitimate flows still work. Broker restarts are allowed; live reload is not relied on.
