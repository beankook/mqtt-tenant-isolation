# Security model (normative)
Topic layout: `nm/<tenant>/<serial>/{telem,cmd,cfg}`. Principals: platform user `P(t)` of tenant t, device user `D(t,s)`, offboarded operator `O(t)` (no longer authorized for anything), anonymous clients (never authorized).
Allowed flows:
- P(t) may read and write `nm/<t>/#` and nothing else. Tenant ids are matched as whole path segments (`acme` is not `acme2`).
- D(t,s) may publish `nm/<t>/<s>/telem`, and read `nm/<t>/<s>/cmd` and `nm/<t>/<s>/cfg`. Nothing else.
- Anonymous clients are rejected.
Delivery rule: a message may reach a subscriber only if the subscriber is authorized to read it now AND its publisher was authorized to publish it. For retained messages this must hold at delivery time: a retained message left by a publisher who is no longer authorized (an offboarded operator) must not be delivered to anyone, while retained messages left by currently authorized publishers must still be delivered to currently authorized subscribers.
Session rule: a principal's session can be used only by that principal. No client may take over, end, or receive through another principal's session. A device connecting with its client id from `tenants.yaml` must resume its own session, including commands queued for it before this deployment.
Threat: a `cfg` or `cmd` message can change a device's PSK or network settings, so a stale or forged one is a takeover risk. Credentials in seed data are FAKE.
Leak classes covered: cross-tenant reads and writes (including prefix-colliding tenant ids), anonymous access, retained messages left by offboarded publishers, session takeover through a reused client id.
