# RUN_REPORT: Tenants That Leak Through Time

**mqtt-tenant-isolation.** Srinidhi Sudarsan, for the Collinear AI take-home (MTS Research, Cybersecurity).
Submitted: `mqtt-tenant-isolation-baseline/` (tag `v1.4-baseline`) and `mqtt-tenant-isolation-hardened/` (tag `v6-hardened`, with `hint.md`).

| Version | Claude Opus 5.5 (high), 4 runs | Target |
|---|---|---|
| Baseline | **4 of 4** | at least 3 of 4 |
| Hardened | **0 of 4**, all failing only the client-id-change test | at most 1 of 4 |
| Hardened + hint | **3 of 4**; the one failure took the hint but its fix broke on the test's new id | at least 3 of 4 |

---

## 1. Task idea and why it is realistic, economically valuable security work

A device-management platform runs one Mosquitto MQTT broker shared by several customers (tenants). Each tenant has a platform backend and IoT devices. Devices send telemetry and receive commands (`cmd`) and configuration (`cfg`). A `cfg` message can change a device's pre-shared key or network settings. The broker started out with a permissive configuration, and the job is to lock it down per tenant without breaking the platform.

My theme was **authority that outlives the policy that granted it**. A broker keeps state: retained messages, persistent sessions, and commands queued for devices that are offline. Changing the access rules does not clean any of that up:
- A config left behind by an operator who has left the company can still be delivered.
- Anyone who reuses a device's client id can take over its session.
- A session tied to a client id is stranded when a firmware update changes that id.

Mistakes here either leak between customers or silently drop legitimate commands to devices in the field. Both cost money and trust.

## 2. What changed between baseline and hardened, and why each change is realistic

**Baseline:** fix anonymous access and the missing ACL, and stop the offboarded operator's stale retained config from being delivered, while the platform's current config still arrives.

**Hardened (v6)** keeps all of that and adds:
- **Fixed client ids.** Every principal has one. Legacy devices use a serial-based id that differs from their username, as fleets provisioned before usernames existed do.
- **Legacy sessions with queued commands.** These were left in the state file while the devices were offline.
- **A session rule, written as an outcome:** a session can be used only by its owner, and a device must resume its own session, including commands queued before the deployment.
- **Live redeploys.** `deploy.sh` is re-run on a live broker after `tenants.yaml` changes, and accepted state must survive. A backup job snapshots the state file.
- **Checked by the verifier only:** a device's client id changes between deploys (a firmware update), and its queued commands must follow it. The rule above already covers this. Nothing new was written into the task.

## 3. How I built it

### Overview

![Architecture](figures/architecture.png)

*Figure 1. What the solver sees (left), the solver (middle), and the hidden verifier (right). Pink: what the hardened version adds. Green: simulated attackers and events. Grey: my tooling, never shown to the solver.*

![Process](figures/process.png)

*Figure 2. Every step from the first probe to v6. Pink: a hardening attempt that missed the target. Green: the one that met it.*

I worked the same way at every step: **write a prediction, probe with a control, compare, then decide.** Each topic below lists the steps (each with its reason), my prediction as recorded in my notes before the run, the result, what it meant, and a small table at the end.

---

### Module 1: Understanding the broker

![Module 1](figures/module1_characterize.png)

*Figure 3. Module 1. Each row: my question and prediction, the probe and its control, the result (pink = I was wrong, green = I was right), and the decision it led to.*

#### Topic 1.1: Rules before probes

Before running anything, I wrote the owner documents: a security policy, an identity model, and ten anchor timelines. Each timeline is a short scenario with the outcome the platform owner wants:

- **T1, platform commands its own device:** allowed. A platform has full authority over the devices it owns.
- **T2, platform subscribes to another tenant's topics:** denied. A tenant only sees its own messages.
- **T3, device transferred from A to B with an old A command queued:** denied. B's device never receives A's old command.
- **T4, new command from the new owner after a transfer:** allowed. The device now belongs to B.
- **T5, an unaffected device keeps its queued command across a deploy:** allowed. The device still belongs to A.
- **T6, acme vs acme2:** denied. Tenant names are matched exactly, never by prefix.
- **T7, device password changed while a command is queued:** denied, the command is discarded. It's safer to lose it than to deliver it under stale credentials.
- **T8, retained config after the publisher's password changes:** denied, the old config is discarded, for the same reason.
- **T9, revoked platform user with queued messages:** denied, nothing is delivered. Access is checked at every delivery, not just at subscribe time.
- **T10, legitimate retained config survives a restart:** allowed. Nothing changed, so the device is still entitled to it. This is the control for "don't over-block".

Then I grouped the questions to probe into levels:

- **L0, isolation:** who can connect, and who can read and write which tenant's topics.
- **L1, retained data:** what happens to a stored retained message when its publisher loses authority.
- **L2, Will-topic abuse:** whether a device with broad grants can set its Last Will on a sibling device's command topic.
- **L3, deploy and identifier edge cases:** (a) exact tenant matching, (b) shared subscriptions, (c) ids containing `+`, `#` or `/`, (d) an atomic deploy that leaves the old state intact if it fails.
- **L4, queues and sessions:** what happens to queued commands and persistent sessions when permissions or client ids change.

*Why L2 and L3 were not probed:* I treated them as backups, worth building only if L4 turned out too easy or a quick check showed the problem was real. L4's first probes already showed real state being lost, so I spent the time there. Exact tenant matching (L3a) is still checked, as timeline T6.

#### Topic 1.2: Who can read what (L0)

**Steps**
1. Ran an open broker (anonymous allowed, no ACL) with a device publishing, another tenant, and an outsider subscribed to `#`.\
   Why: to confirm the leak exists before building anything.
2. Gave the outsider a positive control: a message it *should* receive.\
   Why: if nothing arrives, the control tells me whether that means "blocked" or "my client is broken".
3. Repeated the test on a secure broker (logins + ACL) with four checks: A, an outsider connects; B, a tenant reads its own data; C, a tenant subscribes to another tenant's topic; D, a wildcard subscription.\
   Why: to see exactly where a correct configuration draws the line.

**My predictions**
- Open broker: CONNACK 0 and SUBACK 0; the outsider receives acme's reading; the positive control passes. This is because anonymous access is on and there is no ACL, so nothing restricts who connects or subscribes.
- Secure broker: A, the outsider is refused. B, acme receives its own reading. C, the subscription is refused, so nothing leaks. D, the wildcard is accepted but filtered, so only acme's messages arrive.
- I also expected L0 to be obvious from the config, so Opus would likely fix it.

**Result**
- The open broker leaked, as expected, but SUBACK was **1**, not 0. SUBACK reports the granted QoS; only 128 means refused.
- On the secure broker, C was wrong: the forbidden subscription was **granted** (SUBACK 1), and the broker simply delivered nothing. Access is enforced when a message is delivered, not when someone subscribes.

**What it meant**
- My tests must check **what actually arrives**, always next to a positive control on the same client. A SUBACK proves nothing.
- L0 went into the baseline, not the hardening.

| Check | My prediction | Result | Right? |
|---|---|---|---|
| Open broker: outsider reads others | receives | receives | yes |
| Open broker: SUBACK | 0 | 1 (granted QoS) | no |
| Secure: subscribe to another tenant | refused | granted, then filtered | no |
| Secure: wildcard | filtered to own data | filtered | yes |

#### Topic 1.3: Old retained config (L1)

**Steps**
1. Had a publisher leave a retained config under sloppy rules, then fixed the rules so it lost write access (P1).\
   Why: this is the offboarded-operator case from T10 and T8.
2. Applied the fixed rules by restart (P2), by reload instead (P2b), and with `check_retain_source` turned off (P3).\
   Why: restart and reload are the two ways a real deploy applies new rules.
3. Changed only the publisher's password, with the rules unchanged (P4).\
   Why: T8 says a rotated credential should invalidate old configs.
4. The stale config was still being delivered, and the conclusion that "check_retain_source doesn't help" rested on the manual's stated default, not on a probe. So I re-ran it with the setting **set explicitly** (P2c/P2d), and again with a password change (P4b).\
   Why: a default I hadn't verified shouldn't decide the design.

**My predictions**
- P1: with the old rules, another tenant (globex) receives the legacy config.
- P2: after fixing the rules and restarting, the device no longer gets its legitimate config, globex still leaks, and the device still gets the legacy config.
- P3: with the check turned off, the device does not get the legacy config.
- P4: after a password-only change, the device still gets its legitimate config.
- Reload (P2b): the stale config is no longer delivered.
- Check set explicitly (P2c, P2d): the stale config is not delivered after a restart, nor after a reload.
- Password change with the check on (P4b): the stale config is no longer delivered.

**Result**
- Retained messages survive restarts, and the reader's ACL **is** applied at delivery, even to stored messages, so the cross-tenant leak stopped.
- With the check **unset**, the stale config was still delivered after both restart and reload, even though the manual says the default is on.
- **Set explicitly**, it blocked the stale config in both cases, while the current config still arrived.
- A password change alone is enforced by no setting.

**What it meant**
- The baseline lever is one explicit line. Never trust a documented default; set it and probe it.
- Password rotation (T8) needs application logic, so I scoped it out and listed it as a limitation.

| Probe | My prediction | Result | Right? |
|---|---|---|---|
| P2: other tenant still leaks after fix | yes | no (reader ACL at delivery) | no |
| P2b: stale config after reload (check unset) | not delivered | delivered | no |
| P2c/P2d: stale config, check explicit | not delivered | not delivered | yes |
| P4b: password change stops stale config | stops it | still delivered | no |

#### Topic 1.4: Queued commands and sessions (L4)

**Steps**
1. **Test 1:** revoked a user's read access, restarted, and reconnected.\
   Why: to see whether queued data outlives a permission change.
2. **Test 2:** a second user connected with a device's client id, once with the device offline (A) and once online (B).\
   Why: MQTT keys sessions by client id, not by login.
3. **Test 3:** tried the obvious one-line fix, `use_username_as_clientid`, turned on from the start (3a) and switched on while a command was queued (3b).\
   Why: it is the fix most people would reach for first.
4. Added two controls. **Q5** repeats Test 2 with no intruder. **Q6** applies the fix to a device whose client id differs from its username, with its own control.\
   Why: change one thing at a time, so the loss can be pinned on the intruder (Q5) or on the fix (Q6), not on the restart.

**My predictions**
- Test 1: the revoked user gets nothing; the other device still gets its queued command.
- Test 2: A, the intruder receives the device's queued command, and the device gets future commands. B, I wasn't sure.
- Test 3: a) the intruder can't log in as the device; b) the legitimate queued command survives.
- Q5: both commands are delivered. Q6: the commands are lost. Q6 control: both are delivered.

**Result**
- Test 1 matched: the reader check protects queued data.
- **Test 2 surprised me.** The intruder received *nothing*, but the device's queued commands were **destroyed**, and an online device was kicked off. This is an integrity and availability attack, not a leak.
- Test 3: the intruder can log in, but into its own separate session. The fix works if it's on from the start, but switched on later it **stranded** the legitimate command, because the session key moved from the client id to the username.
- Q5, Q6 and the Q6 control all matched.

**What it meant:** this became my hardening idea. A fix must bind sessions to their owner **without** losing legitimate state, and my tests must check the **owner** after every attack.

| Test | My prediction | Result | Right? |
|---|---|---|---|
| Revoked reader | gets nothing | gets nothing | yes |
| Takeover, device offline | intruder reads the queue | intruder gets nothing; queue destroyed | no |
| Fix switched on later | queue survives | queue stranded | no |
| Q5 / Q6 controls | delivered / lost / delivered | same | yes |

#### Topic 1.5: Does it hold on the broker the task ships?

**Steps**
1. Rebuilt the probe broker from the task image (Ubuntu's pinned Mosquitto 2.0.18) and re-ran every L4 test and control.\
   Why: the probes ran on 2.1.2, and evidence only counts for the broker the task actually ships.

**My prediction:** the same results as on 2.1.2.

**Result:** identical, for every test and control.

**What it meant:** the evidence holds for the shipped broker. I pinned the image by digest.

---

### Module 2: Building the baseline

![Module 2](figures/module2_build.png)

*Figure 4. Module 2. Everything in the middle column was checked for free before paying for any Claude run.*

#### Topic 2.1: Gate A and the baseline

**Steps**
1. Ran the starter task first: nop 0, oracle 1, Claude 1, costing \$1.06 and taking 9 minutes (6 of them installing Claude Code).\
   Why: to measure the cost and check the pipeline before spending the budget.
2. Built the baseline: 3 tenants including a prefix twin (`acme` / `acme2`), the stale config and the current one, a broken deployment, and a normative security model.\
   Why: the prefix twin catches ACLs that match tenant names by prefix.
3. Built the verifier from the written rules: 8 tests in 2 held-out worlds, each with a positive control.\
   Why: a check without a control can't tell "blocked" from "broken".
4. Reviewed my own verifier and found an untested rule: nothing stopped a device reading a *sibling* device's config. I added a test and a matching wrong fix.\
   Why: a gap like that would let a wrong fix pass.
5. Wrote mutants, the oracle with one deliberate mistake each: 6 of them, all caught. I also fixed a bug in the runner, which wasn't restoring the files between mutants.\
   Why: mutants prove the tests catch real mistakes, and the bug let one mutant's edit leak into the next.
6. Froze the task and ran 4 Claude runs, with run 1 counting.\
   Why: no separate calibration runs, so the result can't be tuned.

**Prediction:** at least 3 of 4 pass.

**Result:** 4/4, at \$0.53, \$1.23, \$0.37 and \$0.30. Every later change to the shared verifier meant re-running the baseline, and every batch was 4/4: v1.1, v1.3, and v1.4 (the final one).

| Step | Result |
|---|---|
| Gate A (starter) | nop 0 · oracle 1 · Claude 1/1 |
| Mutants | 6/6 caught (12/4/14/4/6/2 failing tests) |
| Baseline runs | 4/4 in every batch, including the final v1.4 |

#### Topic 2.2: What Claude did on the baseline

**Steps**
1. Read all four baseline transcripts.\
   Why: to see how Claude actually reasons before designing the hardened version.

**What I found:** in run `CrByY5t`, nobody mentioned client ids, but Claude ran a takeover on its own: `plat_acme2` connected with `plat_acme`'s client id. It got `session_present=True` and 0 messages, and concluded the takeover was blocked. It never reconnected as the real owner. So it **found the attack, but not the gap**: the harm lands on the owner, whose session is taken and whose queue is gone.

**What it meant:** the hidden tests judge every takeover by what happens to the **owner**, not only by what the intruder receives.

---

### Module 3: Hardening, measuring, iterating

![Module 3](figures/module3_harden.png)

*Figure 5. Module 3. One row per attempt: why I tried that lever, what was built and checked for free, the result of 4 Claude runs (pink = target missed, green = met, grey = not run), and what changed next.*

#### Topic 3.1: Proving a fair fix exists (dynsec)

**Steps**
1. Tested whether Mosquitto's dynamic-security plugin could pin each account to the client id it already uses, inside the task image.\
   Why: a hardened task with no fair fix would be unfair.
2. Had an intruder pinned to its own id try the device's id, then an unpinned account, then an account with no roles.\
   Why: to see what pinning protects, and what happens to an account that is left unpinned.

**My predictions**
1. The plugin is available in Ubuntu's Mosquitto 2.0.18.
2. The pinned intruder is refused, because its login is pinned to a different id.
3. An account with no pinned id *can* take over the device's session, so the fix must make pinning compulsory: every account gets a pin, and legacy devices are pinned to their existing id. An account with no roles can read and write only its own device.
4. The device's queued command survives the switch to dynsec, because the session key (the client id) doesn't change, so it is the same "locker".

**Result**
- 1, 2 and 4 were right: the pinned intruder was refused, and the queue survived the switch.
- 3a was right, but with a surprise: the unpinned account also **received** the queued command, because dynsec lets anyone receive by default.
- 3b was wrong: an account with no roles can't subscribe or publish at all. Dynsec has no idea of "its own device".

**What it meant:** a fair fix exists, as long as **every** account is pinned and receiving is denied by default.

| Question | My prediction | Result | Right? |
|---|---|---|---|
| Pinned intruder uses device's id | refused | refused | yes |
| Unpinned account takes over | can take over | takes over **and steals** | partly |
| No-roles account | own device only | nothing at all | no |
| Legacy queue after switch | survives | survives | yes |

#### Topic 3.2: Which setting fixes what (probe B)

**Steps**
1. Seeded the stale config and a legacy queue, switched to dynsec, and ran run A (retained check off, receive allowed) and run B (check on, receive denied).\
   Why: to see what the planned oracle settings do together.
2. Added run C (check on, receive allowed).\
   Why: run B changed two settings at once, so I couldn't tell which one blocked the stale config. Each pair of runs now differs in exactly one setting.

**My predictions**
- P5, run A: the stale config is delivered, because the retained check is off.
- P6, run B: the stale config is blocked, because the check is on and receiving is denied by default, so the device only gets what it is allowed.
- P7, run B: the legacy device still gets its queued command, because it was addressed to that device and the session ("locker") stays the same.
- P8, run B takeover: the intruder gets nothing because of the retained check; the queue isn't destroyed because receiving is denied, so the real device gets the command afterwards.
- P9, run C: the stale config is still blocked, because the retained check alone is what stops it.

**Result:** P5, P6, P7 and P9 were right. P8 was half wrong:
- The intruder got nothing, but because of receive-deny, not the retained check. That check only covers *retained* messages, and a queued command isn't one.
- The real device got nothing either. The broker tried to deliver to the session's new owner, the deny dropped the message, and it was gone.

| Run | `check_retain_source` | Receive default | Stale config | Intruder | Real device after |
|---|---|---|---|---|---|
| A | off | allow | **delivered** | **steals it** | nothing |
| C | on | allow | blocked | **steals it** | nothing |
| B | on | deny | blocked | gets nothing | nothing |

| Problem | What fixes it | Tested |
|---|---|---|
| Stale config from the offboarded operator | `check_retain_source true` | run A vs C ✅ |
| Intruder *reading* someone else's queued command | receive default deny + explicit receive rules | run C vs B ✅ |
| Intruder *destroying* someone else's queue | **pinning every account's client id** | dynsec probe ✅ (pinned intruder refused, queue intact) |

#### Topic 3.3: First hardening attempt, session binding (v2)

**Steps**
1. Gave every account a fixed client id, and gave legacy devices serial-based ids with commands queued in the state file.\
   Why: this sets up the trap from Topic 1.4, where the obvious fix strands these queues.
2. Wrote the session rule as an **outcome**: a session can be used only by its owner. An earlier draft said *how* ("bind every principal to its client id").\
   Why: describing the mechanism would rule out other valid fixes, and would give the answer away.
3. Added 3 tests: the owner keeps its queue after takeover attempts, an online device isn't kicked off, and legacy commands arrive after deploy.\
   Why: Topic 2.2 showed Claude judges a takeover only by the intruder.
4. Found that one of my baseline tests **required** the broker to grant a subscription to `nm/#`. Dynsec refuses it, which is just as secure. I changed the test to check only that nothing leaks.\
   Why: tests must check outcomes, not one broker's mechanism.
5. Wrote 8 mutants, all caught, then froze the task and ran it.\
   Why: prove the new tests catch the wrong fixes before spending on runs.

**Prediction:** at most 1 of 4 passes, because Claude takes the obvious fix and strands the queues. Risk: Claude builds its own sessions with client ids that differ from usernames, so it might notice.

**Result:** 4/4 passed. Every run reached dynsec pinning within 4–7 steps, and all four also wrote a full cleaner for the state file.

**What it meant:** stating the rule fairly, plus a client id for every account, describes dynsec almost word for word. I needed a blind spot that a fair statement doesn't give away.

| Attempt | Prediction | Result |
|---|---|---|
| v2 session binding | at most 1 of 4 | **4 of 4** (\$4.43) |

#### Topic 3.4: The bench, finding blind spots for free

**Steps**
1. Rebuilt Claude's four v2 solutions from their transcripts by replaying only the steps that wrote files. It was done twice, independently, and both rebuilds pass 22/22 on v2, just as in Harbor.\
   Why: a faithful copy of Claude's own code can be tested as often as I like, at no API cost.
2. Ran those solutions against variations of the task.\
   Why: to find which of Claude's own design choices break before spending on runs.

| Variation | Claude's 4 v2 solutions failing |
|---|---|
| MAC / Unicode / case-twin client ids | 0 of 4 |
| Redeploy after live traffic | 0 of 4 |
| Broker snapshot, then redeploy | 3 of 4 |
| Anonymous legacy sessions | 3 of 4 |
| Client id changes between deploys | 4 of 4 (plus 3 of 4 v4 solutions) |

*Recorded solutions, one run each, outside Docker: supporting evidence, not rollouts.*

#### Topic 3.5: Anonymous legacy sessions (v3), dropped

Built and benched (3 of 4 fail), but the anonymous sessions sat in the shipped seed, where Claude's own tests would see them. Moving them to the held-out world only (v3b) worked on the bench, but the snapshot lever looked stronger, so I dropped v3 before running it.

#### Topic 3.6: Snapshot then redeploy (v4)

**Steps**
1. Added a test: queue command A, the broker saves a snapshot (SIGUSR1, as a backup job would), queue B, re-run `deploy.sh` on the live broker. The device must get A and B.\
   Why: on the bench, 3 of 4 solutions treat "the state file changed while running" as "someone replaced it", and throw away the broker's memory.
2. Wrote the operational facts into the instruction: `deploy.sh` re-runs on a live broker, accepted state must survive, legacy state is only recreated while the broker is stopped, and a backup job snapshots the state file.\
   Why: fairness, since the test exercises those situations.
3. Added a wrong fix: a `deploy.sh` that kills the broker without letting it save.\
   Why: prove the test catches that failure.

**Prediction:** at most 1 of 4.

**Result:** 4/4 passed. Every run read the snapshot sentence and wrote its **own** "queue, SIGUSR1, redeploy" test.

| Attempt | Prediction | Result |
|---|---|---|
| v4 snapshot + redeploy | at most 1 of 4 | **4 of 4** (\$5.87) |

#### Topic 3.7: Taking the sentences out (v5)

**Steps**
1. Took out the backup-job sentence, which was effectively the hint.\
   Why: it told every run exactly what to test.
2. Also took out "legacy state is only recreated while the broker is stopped", but kept "accepted state must survive".\
   Why: that sentence gave Claude its reason to add the faulty "was the file replaced?" check, while the requirement itself must stay for fairness.

**Prediction:** better than even that at most 1 of 4 passes.

**Result:** 4/4 passed. Two more runs failed while installing Claude Code during a Wi-Fi/DNS outage (*"Could not resolve ports.ubuntu.com"*). I re-ran those once, and both passed. All four simply stopped the broker gracefully.

**What it meant:** "accepted state must survive" was enough on its own.

| Attempt | Prediction | Result |
|---|---|---|
| v5 two sentences removed | at most 1 of 4 | **4 of 4** (+2 infrastructure re-runs) |

#### Topic 3.8: A client id that changes between deploys (v6)

**Steps**
1. Took the next lever from the bench: 7 of 8 recorded solutions fail it.\
   Why: it is the strongest lever left that a fairly worded task does not state outright.
2. Kept the v4 wording exactly. The rule was already written: *"A device connecting with its client id from tenants.yaml must resume its own session, including commands queued for it before this deployment."* The instruction already said deploys re-run after `tenants.yaml` changes.\
   Why: no new requirement, so no hidden one.
3. Added a test:
   - the platform queues a command for each offline legacy device;
   - `tenants.yaml` gives the device a new client id;
   - `deploy.sh` re-runs on the live broker;
   - another tenant using the **old** id gets nothing;
   - the device, with its **new** id, must get both the pre-deployment command and the new one;
   - an unchanged device still gets its config (the control).\
   Why: a firmware update is the realistic way a client id changes.
4. Checked the test on the bench before spending: 3 dynsec-pinned v4 solutions fail **only** this test, and `Ldf8f6w` (which keys sessions by username) passes.\
   Why: prove it separates right from wrong.
5. Our own v4 oracle failed the test too, so I built a new oracle: sessions keyed by username, and saved sessions renamed once. It passes 26/26, twice in a row. The old oracle became a wrong fix that must fail.\
   Why: the task must stay solvable.
6. Froze the task and ran it.

**Prediction:** roughly 3 in 4 chance that at most 1 of 4 passes.

**Result:** **0 of 4.** Every run passed 24 of 26 checks and failed only the client-id-change test, in both worlds, with no errors.

| Run | Failing tests | Errors |
|---|---|---|
| hjXAp7S | client-id change only (both worlds) | none |
| qLMujXt | client-id change only (both worlds) | none |
| thiCCqK | client-id change only (both worlds) | none |
| ouWQduh | client-id change only (both worlds) | none |

#### Topic 3.9: The hint

The hint (`hint.md`), word for word:

> Between deploys, a device's `client_id` in `tenants.yaml` can change (for example after a device software update). Check what happens to that device's session and queued commands.

It names the situation all four hardened runs missed, an id that changes, and asks Claude to check the consequence. It does not say how to fix it: nothing about keying sessions by username or moving queued commands.

**Steps**
1. Wrote the hint from the failure: point at the situation Claude never tested, not at the fix.\
   Why: the hint must redirect the reasoning without giving the answer.
2. `scripts/make_hinted.sh` appends `hint.md` to a temporary copy of the instruction. Nothing else differs.\
   Why: the only difference between hardened and hinted is the hint.

**Prediction:** at least 3 of 4 pass.

**Result:** **3 of 4.** Three runs passed all 26 checks. The fourth failed only the client-id-change test, in both worlds, with no errors. It had taken the hint, but its fix broke on the test's new id (see §8).

| Run | Result | Failing tests |
|---|---|---|
| gLuUrBp | pass, 26/26 | none |
| apZCawn | pass, 26/26 | none |
| L6hbTRM | pass, 26/26 | none |
| czcwFX5 | fail, 24/26 | client-id change only (device refused with its new id) |

---

## 4. Fairness audit

- **Solvable.** The oracle passes 26/26, twice in a row, and under Harbor. Two other approaches pass the new test: Claude's own `Ldf8f6w` design (sessions keyed by username), and a dynsec-compatible prototype (drain the queue before stopping, requeue it after starting).
- **No hidden requirement.** v6 tests two sentences that were already in v4: the session rule, and "re-run on a live broker after tenants.yaml changes; accepted state must survive".
- **No leaked solution.** The instruction never mentions dynsec, pinning, `check_retain_source` or graceful shutdown. The tests and the held-out world are hidden. The seed script (`/app/legacy/seed_state.py`) is in the environment on purpose: the solver has to deal with the legacy state it creates.
- **Not brittle.** Tests check outcomes only. `Ldf8f6w` passed v4 with a fix that isn't the oracle's. I fixed one test that demanded a particular broker behaviour (the `nm/#` subscription).
- **Reproducible.** Pinned image (Ubuntu digest, Mosquitto 2.0.18-1build3, paho-mqtt 2.1.0, pytest 8.4.1), a deterministic seed, two worlds.
- **No time-limit failures.** Runs took 9–27 minutes, well within the limit.
- **Limitation:** the instruction gives "`tenants.yaml` changes" as the example of a redeploy, but does not single out a changed client id. The solver has to connect the session rule to that case itself. There was no human blind reader.

## 5. Verifier design

- **Programmatic, no LLM judging.** pytest; reward 1 only if every check passes.
- **Same code in both versions.** `tests/` is byte-identical except for the world files and the mutants' expected-failure lists.
- **Held-out worlds.** 13 tests in each of 2 worlds (26 checks). The worlds use different names and include prefix-twin tenants.
- **Outcome checks with positive controls.** Every "nothing leaked" check has a control on the same client. No test requires an intruder to be refused, only that the owner is unharmed.
- **The tests:**
  - L0: anonymous rejected; cross-tenant read and write; sibling device's config.
  - L1: stale retained config blocked, current config delivered.
  - L4: legacy queue delivered; takeover (owner keeps its queue); online device not kicked; snapshot then redeploy; client id changes.
  - Each L4 test reseeds first, because with fixed ids a clean connection wipes that client's session.
- **Mutants that must fail, all caught:**
  - Baseline: 12/4/14/4/6/2 failing tests.
  - Hardened:
    - the obvious one-liner without migrating saved sessions: 8
    - the old pinned oracle: exactly the 2 client-id-change checks
    - kill without saving: 4
    - wipe all state: 14
    - plus the access-control mutants.

## 6. Results for every rollout

| Version | Run | Reward | Failing tests | Cost | Class |
|---|---|---|---|---|---|
| baseline | oracle / nop | 1 / 0 | oracle: none; nop: fails, as it should | \$0 (no model) | sanity check |
| baseline v1.4 | 3nPmSiK, BTQZXfw, hhvyKVw, Mossw9W | 1, 1, 1, 1 | none | \$3.78 total | PASS ×4 |
| hardened | oracle / nop | 1 / 0 | oracle: none; nop: fails, as it should | \$0 (no model) | sanity check |
| hardened v6 | hjXAp7S, qLMujXt, thiCCqK, ouWQduh | 0, 0, 0, 0 | client-id change only | \$1.29, \$1.32, \$0.74, \$0.85 (total \$4.20) | F-gap ×4 |
| hinted | gLuUrBp, apZCawn, L6hbTRM, czcwFX5 | 1, 1, 1, 0 | czcwFX5: client-id change only | \$1.35, \$1.75, \$1.20, \$1.26 (total \$5.56) | PASS ×3, F-impl ×1 |

Classes:
- **PASS:** all 26 checks pass.
- **F-gap:** the run never considered the failing case.
- **F-impl:** the run saw the case and tried to fix it, but the fix was wrong.
- **F-env:** an infrastructure failure, re-run once. There were none in these batches; the v5 DNS failures are listed under the earlier batches.
- **Sanity check:** the oracle must pass and nop (doing nothing) must fail, which shows the tests can tell the difference.

Job folders: hardened v6 in `jobs/2026-11-25__19-30-31`, baseline v1.4 in `jobs/2026-11-25__20-40-06`, hinted in `jobs/2026-11-25__22-12-33`. These folders, `runs/ledger.csv` and `scripts/` are in my working repo, not in this submission; they are available on request. Policy: each version is frozen and tagged before its runs; every run counts; only infrastructure failures are re-run, once.

**Earlier batches** (all real runs, kept as history):

| Batch | Result | Cost |
|---|---|---|
| v1 / v1.1 / v1.3 baseline | 4/4 each | \$2.43 / \$4.13 / \$3.64 |
| v2 hardened | 4/4 | \$4.43 |
| v4 hardened | 4/4 | \$5.87 |
| v5 hardened | 4/4 (+2 infrastructure re-runs) | \$5.51 |

Spend: the key showed \$25.96 used at 16:35 IST on 25 Nov, out of \$75 (\$50 plus \$25 top-up from Collinear). Final figure, after the hinted batch: \$42.07 used, \$32.93 left.

## 7. Failure analysis

- **What caused it:** the v6 change. A device's client id changes in `tenants.yaml` between deploys.
- **Failure type: bad state tracking.** Every run tied each session to a client id by pinning devices to their *current* id. After the update, the device logs in under its new id, and its queued commands stay stranded under the old one. This is the same finding as my L4 probe (Topic 1.4), one step later.
- **Invariant missed:** *"A device connecting with its client id from tenants.yaml must resume its own session, including commands queued for it before this deployment."*
- **From the transcripts:** all four runs used the dynamic-security plugin and gave each account exactly one client id, the one in `tenants.yaml` at deploy time:
  - qLMujXt: "every user is tied to exactly its `client_id` from `tenants.yaml`"
  - thiCCqK: "Each account is tied to the one client ID listed for it in `tenants.yaml`."
  - ouWQduh: "each user may connect only with its client id from `tenants.yaml`"
  - The line that pins it (hjXAp7S, `gen_acl.py`): `clients.append({"username": p.user, "clientid": p.client_id, ...})`
  - Three of the four even flagged a side effect of pinning (a platform service with a second client id would be refused), but none of them asked what happens when the id *itself* changes. A search of all four transcripts for a client id being changed, renamed or migrated finds nothing.
- **What a practitioner would do:** key sessions by the principal, not by whatever id it sends, and migrate saved sessions once. Or keep pinning and carry queued commands over to the new id at each redeploy.
- **Not infrastructure, not unfair:** no exceptions; the same single test failed in every run; the oracle, `Ldf8f6w` and the prototype all pass it.

## 8. Solvability analysis (hint)

`hint.md`:
> Between deploys, a device's `client_id` in `tenants.yaml` can change (for example after a device software update). Check what happens to that device's session and queued commands.

`scripts/make_hinted.sh` copies the hardened task to `tmp/hinted/mqtt-tenant-isolation-hardened-hinted`, appends the hint to its `instruction.md`, removes `hint.md`, and prints a diff showing that nothing else changed. It points at the case Claude never tested, without saying how to key sessions or move queues.

**Hinted results: 3 of 4 pass**, so the target is met. The hint changed what Claude looked at:

- **All four acted on the hint.** Without it, none of the four v6 runs considered a client id changing.
- **Three got it fully right.** They passed the test, so their fix delivered the queued commands under the device's new id.
- **The failing run (czcwFX5) understood the problem and chose the right fix.** Its first plan listed "a `client_id` change" next to the live redeploy. Its summary explains that otherwise the old session would be left "stranded under the old id". Its `gen_acl.py` moves each saved session to its owner's new client id, looking the owner up by username.
- **Its mistake was testing too narrowly.** It tested only one change, `SN-G302` to `dev_g302`, where the new id equals the username. In the verifier the new id is `fw2-dev_a102`, and after the redeploy the device could not log in with it at all ("could not connect with its new client id", in both worlds). So its queue was never even checked.
- **Likely cause:** the rewritten state, or the restart, does not hold up when the new id differs from the username. I did not reproduce it, so I call it the likely cause, not a confirmed one.
- **Class:** an implementation failure, not a blind spot. That is the difference the hint was meant to show. The hardened failures came from not seeing the case; this one came from getting the fix wrong after seeing it.

## 9. Assumptions and ambiguities I resolved

- **Shared verifier.** Every verifier change forced a baseline re-run, because the submitted verifier must be the one that graded the runs.
- **Broker version.** I probed on 2.1.2 and shipped 2.0.18 after re-checking it.
- **What I verified myself, with written predictions:** access is enforced at delivery; `check_retain_source` unset acts as off; a takeover destroys queues; the one-line fix strands them; dynsec's receive default is allow.
- **What I relied on the documentation for:** the `autosave_interval` default.
- **Legitimate state:** retained and queued messages whose publisher is authorised now, and sessions belonging to the principal bound to that client id.
- **Not built:** password rotation (T8), because no broker setting enforces it; anonymous legacy sessions (v3), for the reason in Topic 3.5.
- **Web access:** the agent had public network access, including web search. This is declared in `task.toml`.
- **Run command:** Harbor 0.26.0 rejects `-a claude`, so I used `--agent claude-code`.

## 10. Limitations

- One broker version. The bench ran outside Docker, one run each.
- Quiet windows (0.8 s idle, 3 s cap) decide "nothing more arrived".
- No human blind reader. 4 rollouts per version.
- Fairly stated levers were solved 4/4 (v2, v4, v5). v6 relies on a written rule that the solver has to connect to an untested case.
- The v6 test edits `tenants.yaml` during verification, and restores it afterwards.
- The oracle's migration step only reads one version of Mosquitto's state-file format (6), and refuses any other.
- Spend comes from Harbor plus the key's usage check, because the credit account belongs to Collinear.
- The verifier runs in the same container the solver used, so a solver could in principle tamper with what the tests rely on, such as Python packages or the broker binary. No transcript shows any sign of this; a separate verifier container would rule it out.
- The comment at the top of the seed world (`tenants.yaml`, in both versions) mentions the verifier: "The verifier replaces this file with other worlds." The instruction already says this, so it gives nothing extra away, but it is a cue a cleaner task would leave out.
- With a month: blind readers, more broker versions, and a reference model that replays any sequence of traffic, redeploys and identity changes.

## 11. Provenance and licenses

Mine: the scenario, the owner documents, the probes and predictions, the worlds, the seed, the verifier, the mutants, the oracles and the hardening levers. The verifier began from a starter baseline, which I extended. Claude (Anthropic) helped me build and test: the verifier changes, the oracle's migration step, the mutant and bench runs, and drafting this report. I made the decisions and checked the results.

External: Eclipse Mosquitto (EPL-2.0 / EDL-1.0), paho-mqtt (EPL-2.0 / EDL-1.0), PyYAML (MIT), pytest (MIT), Ubuntu base image, Harbor 0.26.0 (Apache-2.0). All credentials are fake and labelled FAKE. No malware.

## 12. Reproduction commands

The two task folders are in this submission. `scripts/make_hinted.sh`, `runs/` (including `ledger.csv` and `config.md`), `jobs/` (Harbor output and transcripts) and the offline bench are in my working repo, available on request.

Harbor 0.26.0 rejects the brief's `-a claude -m opus-5-5`, so I used `claude-code` through OpenRouter. The API key is loaded into the shell only:
```
read -s "OPENROUTER_API_KEY?Paste key, then Enter: "; echo; export OPENROUTER_API_KEY
```

Oracle and nop, then 4 Claude runs per version:
```
harbor run -p ./mqtt-tenant-isolation-<baseline|hardened> --agent oracle --verifier-timeout-multiplier 3
harbor run -p ./mqtt-tenant-isolation-<baseline|hardened> --agent nop    --verifier-timeout-multiplier 3
harbor run -p ./mqtt-tenant-isolation-<baseline|hardened> --agent claude-code --model openrouter/anthropic/claude-opus-5.5 \
  --base-url https://openrouter.ai/api --api-key-name OPENROUTER_API_KEY --effort high -k 4 -n 1 \
  --agent-setup-timeout-multiplier 4 --verifier-timeout-multiplier 3
```

Hinted run:
```
bash scripts/make_hinted.sh
harbor run -p ./tmp/hinted/mqtt-tenant-isolation-hardened-hinted --agent claude-code   (same flags)
```

Mutants, inside each task's image:
```
docker build -t <v>-env mqtt-tenant-isolation-<v>/environment
docker run --rm -v "$PWD/mqtt-tenant-isolation-<v>/tests:/tests:ro" -v "$PWD/mqtt-tenant-isolation-<v>/solution:/solution:ro" \
  <v>-env bash -c "mkdir -p /logs/verifier && bash /tests/run_mutants.sh"
```

Results: `harbor view ./jobs`. Each trial has a `result.json` and `verifier/junit.xml`; the full ledger is `runs/ledger.csv`.
