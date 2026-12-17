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
Tasks for tonight, from the Dec 15 step list:
- Jerome: merge the PRs once #1 is approved, sandbox test, first Jenkins build, add the Webex credentials to Jenkins.
- Francis: review and approve #1, rename #20.
- John Patrick: push the fingerprint fix to #19, answer Elijah's 2 comments, create the Webex bot and L1 Support space (#13).
- Elijah: push the fixes for Jerome's 2 comments to #3, start the sprint log (#15).

**Done**
- 20:48 Francis renamed #20 to "Add compliance engine, 18 rules and YANG path check".
- 20:48 Elijah pushed 85e3550 to #3: `record` refuses to overwrite an existing file unless `--force` is given (the menu asks first), and export file names use UTC like `fetched_at`. 4 new tests. Answered both of Jerome's comments.
- 20:50 Francis approved #1 (NETCONF client).
- 20:53 John Patrick pushed 2d07a98 to #19: the alert fingerprint includes the device host, with 3 new tests. Answered both of Elijah's comments.
- 20:56–20:57 Jerome merged #1 → #20 → #19 → #3 → #2 → #21 into main.
- Elijah opened #23 (this sprint log).

**Decisions**
- The Webex 5xx retry stays: a duplicate alert is better than L1 missing one, and the retries are limited.
- The duplicate check counts the device, so the same drift on two routers gives two alerts.
- `record` never replaces a recording without `--force`, and all times in file names and reports are UTC.
- Merge order #1 → #20 → #19 → #3 → #2 → #21.

**Blockers**
- #13 (Webex bot and L1 Support space) is still open, so `audit --notify` cannot be tested against the real space yet.
- #22 (Jenkinsfile reads the baseline revision) is still open. It is no longer blocked now that #20 is merged.

**Later on Dec 15 (from GitHub, Jenkins and Webex)**
- John Patrick created the Webex bot "Config Auditor" and the space "L1 Support – Config Auditor" (#13 closed).
- First Jenkins builds of `main`: #1 green, 181 tests; #2 ran the Live audit against the DevNet Catalyst 8000v Always-On router, found drift, marked the build UNSTABLE and sent the Webex alert plus a "Build #2 unstable" message.
- Live run on the real router: 26 checks, 17 failed (against the golden baseline).
- Problem found on the real router: IOS XE 17.15 lists its native YANG model only in the YANG library, not in the NETCONF hello, so rule R00 read the revision as "None". Jerome fixed it in #24 (ask the RFC 8525 library first, then RFC 7895) with a recording of the real device as a test fixture. Francis reviewed it.
- #25 (John Patrick: plain wording in alerts), #26 (Jerome: Jenkins reads the revision from the baseline) and #27 (Francis: a second baseline for the sandbox router) merged. Issues #11, #12, #13 and #22 closed.
- Jenkins build #3 started by itself ("Started by an SCM change") after the merges. Tests went from 181 to 201.

---

## Wed Dec 16 – Thu Dec 17: paper, release and video

**Done**
- Paper written in the shared Google Doc and put together in one "Final Paper" tab with the screenshots as Appendix A. Exported to PDF.
- Video script checked against the rubric (live demo, code by each member, Agile proof, presentation).
- Dec 17: release **v1.0.0** published, project board made public.
- Dec 17: video recorded. Live demo: audit of the real router, Webex alert, check on the router itself. Merging this sprint-log update is the live Jenkins demo in the video.

---

## Sprint review and retrospective

**Demo:** the auditor read the real DevNet router over NETCONF, reported the drift, and sent the L1 alert to Webex. Jenkins built every merge to `main` and ran 201 tests.

**What went well**
- Every pull request was reviewed by its assigned teammate before it was merged. The reviews found two real bugs: the duplicate check ignored the device (#19), and `record` overwrote an existing recording (#3).
- Testing on the real router found the YANG library problem. It was fixed the same night, with a recording of the device so the tests cover it.
- Jenkins marks drift as UNSTABLE, not FAILED, so "the router is out of policy" and "the pipeline is broken" never look the same.

**What to improve**
- We started late. The first pull requests came on the night of Dec 14, and nothing was pushed during the day on Dec 15, so we were a day behind.
- We left the GitHub webhook to the last day, so until then Jenkins found new commits by checking GitHub every 5 minutes. That check stays on as a backup.
- The shared router changes under us (other DevNet users), so the demo must use a baseline made for that router.

**Action items**
- Open small pull requests on the first day of a sprint, not the last.
- Set up the webhook and all credentials in Sprint 0.
- Hold the stand-up at a fixed time and write it in this log the same day.
