# Sprint log

Team: Jerome Ancheta (Scrum Leader), Francis Iñigo B. Torres, John Patrick SD. Naborte, Elijah M. Dela Vega
Sprint: Dec 14–16, 2026 · Goal: a working, tested, CI-built configuration auditor, demoed on the DevNet IOS XE sandbox
Board: https://github.com/users/zaiddan27/projects/2

Times are Philippine time (UTC+8). Only write what really happened.

---

## Mon Dec 14: sprint planning and first pull requests

**Planning** (Google Meet, around 22:00, all four attended)
- Backlog: issues #4–#18 created on the board, one owner each.
- Everyone pushes their own module from their own GitHub account, on its own branch, so each person shows under Contributors.
- Review pairs: Jerome reviews Elijah (#3); Elijah reviews John Patrick (#19) and Jerome (#2); John Patrick reviews Francis (#20); Francis reviews Jerome (#1) and John Patrick (#21).
- Each review needs at least one real comment on a line, and an approval. Screenshots of each PR and approval for the paper and video.
- Jerome merges the PRs in order once they are approved.

**Done (from GitHub)**
- 22:08 Jerome opened #1 (NETCONF client) and #2 (Jenkins pipeline).
- 22:17 Elijah opened #3 (command line, menu, tables, export).
- 22:54 John Patrick opened #19 (Webex notifier).
- 23:03 Francis opened #20 (compliance engine, 18 rules, YANG path check).
- 23:19 John Patrick opened #21 (README).
- Reviews: Elijah approved #19 and #2 (3 comments on #2, answered and fixed in 8fab261). John Patrick approved #20. Francis approved #21. Jerome approved #3 (2 comments).
- 23:29 Jerome opened #22 (follow-up from Elijah's review of #2).

**Blockers**
- #1 had no approval yet, so nothing could be merged.
- Review comments to fix first: Elijah's on #19 (the duplicate check ignored the device, so the same drift on a second router would never be alerted) and Jerome's 2 on #3 (`record` overwrites an existing recording; export names use local time but `fetched_at` is UTC).
- #22 waits on #20, because the baseline file must be on main first.

---

## Tue Dec 15

**Stand-up** (20:35, all four attended)
Tasks for tonight, from the step-by-step guide Jerome sent (TEAM-STEPS-DEC15.md):
- Jerome: merge the PRs once #1 is approved, sandbox test, first Jenkins build, add the Webex credentials to Jenkins.
- Francis: review and approve #1, rename #20.
- John Patrick: push the fingerprint fix to #19, answer Elijah's 2 comments, replace the #19 description, create the Webex bot and L1 Support space (#13) and send Jerome the token and room ID privately.
- Elijah: push the fixes for Jerome's 2 comments to #3, start the sprint log (#15).

Discussed:
- John Patrick asked everyone for their Webex username or email, to invite them to the L1 Support space.
- John Patrick gave Jerome the bot access token and the L1 room ID for Jenkins.
- Jerome asked Francis to review #24, his NETCONF fix from the real sandbox test, and to tune the baseline to the real device for #12 tomorrow.

**Done**
- 20:48 Francis renamed #20 to "Add compliance engine, 18 rules and YANG path check".
- 20:48 Elijah pushed 85e3550 to #3: `record` refuses to overwrite an existing file unless `--force` is given (the menu asks first), and export file names use UTC like `fetched_at`. 4 new tests. Answered both of Jerome's comments.
- 20:50 Francis approved #1 (NETCONF client).
- 20:53 John Patrick pushed 2d07a98 to #19: the alert fingerprint includes the device host, with 3 new tests. Answered both of Elijah's comments and replaced the #19 description.
- 20:56–20:57 Jerome merged #1 → #20 → #19 → #3 → #2 → #21 into main.
- Elijah opened #23 (this sprint log).
- 21:20 Jerome opened #24 (read the native model revision from the YANG library; add a real sandbox recording), after the first real sandbox test.

**Decisions**
- The Webex 5xx retry stays: a duplicate alert is better than L1 missing one, and the retries are limited.
- The duplicate check counts the device, so the same drift on two routers gives two alerts.
- `record` never replaces a recording without `--force`, and all times in file names and reports are UTC.
- Merge order #1 → #20 → #19 → #3 → #2 → #21.
- #12: tune the golden baseline to the real sandbox (revision 2024-08-01, hostname Cat8kv, user admin, logging host 10.10.10.200; details in #24). The security rules stay strict, because those are real findings and they are the drift we demo.

**Blockers**
- #24 needs Francis's review before it can be merged.
- The team still has to be invited to the L1 Support space, and `audit --notify` has not been tested with the new token yet.
- #22 (Jenkinsfile reads the baseline revision) is still open. It is no longer blocked now that #20 is merged.

---

## Wed Dec 16

**Stand-up** (<!-- -->)
- Jerome: <!-- -->
- Francis: <!-- -->
- John Patrick: <!-- -->
- Elijah: <!-- -->

**Done**
- <!-- -->

---

## Sprint review and retrospective

**Demo:** <!-- what was shown, did it work -->

**What went well**
- <!-- -->

**What to improve**
- <!-- -->

**Action items**
- <!-- -->
