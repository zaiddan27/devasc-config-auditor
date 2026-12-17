# Automated Network Configuration Auditor

This tool checks a Cisco IOS XE router for configuration drift. It pulls the running-config over NETCONF (port 830) and compares it to a YANG-modelled golden baseline. It also runs 18 security rules mapped to CIS, NIST SP 800-53 and DISA STIG. It shows the result in the terminal and can export a report. When it finds drift, it alerts Level 1 support in a Webex space. Jenkins runs the tests and an offline audit on every change to `main`, and can audit the live router.

Course: IT26210 System Integration and Architecture, Cisco Networking Academy DevNet Associate (DEVASC). Team NEVER GROW OLD.

Release: [v1.0.0](https://github.com/zaiddan27/devasc-config-auditor/releases/tag/v1.0.0) · Board: [Config Auditor – Final Sprint](https://github.com/users/zaiddan27/projects/2) · Sprint log: [docs/SPRINT-LOG.md](docs/SPRINT-LOG.md)

## Team

| Member | GitHub | Role and work |
|---|---|---|
| Jerome N. Ancheta | `zaiddan27` | Scrum Leader. NETCONF client, Jenkins pipeline |
| Francis Iñigo B. Torres | `frncs-trrs` | Compliance engine, rules and baseline |
| John Patrick SD. Naborte | `pathricky` | Webex Teams integration, README |
| Elijah M. Dela Vega | `ZaiddanSui` | Recorder. CLI tables, menu, report export |

## How it works

```mermaid
flowchart LR
    GH[GitHub push] --> J[Jenkins pipeline]
    J --> A[Auditor: main.py]
    A -- "NETCONF :830 (get-config, read-only)" --> R[IOS XE router]
    R -- running-config XML --> A
    A -- "baseline + rules" --> C{Drift?}
    C -- yes --> W[Webex message to L1 Support]
    C -- no --> OK[Exit 0]
```

Every audit runs two kinds of checks.

1. **Model check (R00).** The device must advertise the same `Cisco-IOS-XE-native` YANG module revision the baseline was written for. If the revision differs, the paths in our baseline may not mean the same thing.
2. **Baseline diff and policy rules.** The baseline holds site values such as hostname, NTP server, syslog host and local user names. Rules R01 to R18 check security settings such as SSH only, no HTTP server and no default SNMP community.

The paths used in the rules and the baseline are also checked against `yang/cisco-xe-17181-native-paths.txt`. That file lists every data path of the audited sections of `Cisco-IOS-XE-native` 17.18.1. A typo in a rule path fails the unit tests. Together, R00, the path list and the RFC 9195 baseline are how we compare against a standardized YANG data model.

To regenerate the path list, install pyang (only needed for this step) and point the script at the folder with the 17.18.1 `.yang` files from [YangModels/yang](https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17181):

```
pip install pyang
python tools/yang_paths.py --yang-dir <folder with the 17181 .yang files>
```

We compare the running datastore to the baseline. We cannot compare to an "intended" datastore, because IOS XE does not support NMDA (RFC 8342) and has no intended datastore. So the baseline file is our intended state.

## Quick start

You need Python 3.11 or newer. The code uses `datetime.UTC` and newer syntax. The DEVASC VM ships an older Python, so install `python3.11` there (for example from the deadsnakes PPA) or run the tool from Windows.

### Windows PowerShell

```powershell
git clone https://github.com/zaiddan27/devasc-config-auditor.git
cd devasc-config-auditor
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

### Linux or DEVASC VM

```bash
git clone https://github.com/zaiddan27/devasc-config-auditor.git
cd devasc-config-auditor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### Fill in `.env`

Get the lab login from the Cisco DevNet Sandbox:

1. Go to <https://developer.cisco.com/sandbox> and sign in.
2. Open **Catalyst 8000v Always On** and click **Launch**. Each launch gives you your own login for about 6 hours.
3. Copy the username and password from the sandbox page into `.env`.

```
NETCONF_HOST=devnetsandboxiosxec8k.cisco.com
NETCONF_PORT=830
NETCONF_USERNAME=<from the sandbox page>
NETCONF_PASSWORD=<from the sandbox page>
NETCONF_HOSTKEY_VERIFY=false
NETCONF_TIMEOUT=30
WEBEX_BOT_TOKEN=
WEBEX_ROOM_ID=
```

### Run it

```
python main.py                  # interactive menu
python main.py show             # print the audited running-config sections
python main.py audit            # audit the live device
python main.py audit --failed-only
python main.py audit --notify   # also alert Webex if drift is found
python main.py audit --notify --force-notify   # send even if already alerted
python main.py audit --export json,csv,html --out-dir reports
python main.py record           # save the live reply to reports/recorded.xml (gitignored)
python main.py record --out FILE
```

Exit codes: `0` compliant, `1` drift found, `2` every other error (bad config, NETCONF failure, bad file, malformed XML). Exit `1` always means drift, so Jenkins can trust it. If a Webex alert fails, the tool prints a warning and keeps the audit's exit code.

### Offline demo (no device needed)

An XML file has no hello capabilities, so pass `--revision` or rule R00 fails.

```
python main.py audit --offline tests/fixtures/running_drift.xml --revision 2025-07-01
python main.py audit --offline tests/fixtures/running_compliant.xml --revision 2025-07-01
python main.py show --offline tests/fixtures/running_drift.xml
```

On Windows, set `PYTHONUTF8=1` if the tables show broken characters.

## Sample output

Command: `python main.py audit --offline tests/fixtures/running_drift.xml --revision 2025-07-01 --failed-only` (exit code 1). The Title and Fix columns are shortened here.

```
┌──────────────────────────────── Audit result ─────────────────────────────────┐
│ DRIFT DETECTED: 6 findings (High 3, Medium 2, Low 1)                          │
│ Device: cat8kv-ngo (offline:running_drift.xml)                                │
│ Baseline: NEVER GROW OLD golden baseline v1                                   │
└───────────────────────────────────────────────────────────────────────────────┘
 Status  Severity  Rule                       Title                    Expected     Actual
 FAIL    High      R02                        VTY lines accept SSH...  not: telnet  telnet
 FAIL    High      R03                        Plain HTTP server...     false        true
 FAIL    High      R14                        No default SNMP...       not: public, public
                                                                       private
 FAIL    Medium    BL:ntp/server/server-list  Baseline: ntp/server...  192.0.2.10   not set
 FAIL    Medium    BL:ntp/server/server-list  Baseline: ntp/server...  not set      198.51.100.77
 FAIL    Low       R05                        Login banner config...   any value    not set
```

Each row also has a Fix column with the IOS command, for example `no ip http server`. Rules that start with `BL:` are baseline differences.

## Rules

All rules use the generic "CIS Cisco IOS XE 17.x Benchmark" as the CIS reference. We did not copy benchmark item numbers. R00 is the model revision check described above.

| ID | Check | Severity | Other mapping |
|---|---|---|---|
| R01 | SSH version 2 only | High | NIST SC-8 |
| R02 | VTY lines accept SSH only (no telnet) | High | NIST SC-8 |
| R03 | Plain HTTP server disabled | High | NIST CM-7 |
| R04 | HTTPS server disabled (we use NETCONF, not RESTCONF) | Medium | NIST CM-7 |
| R05 | Login banner configured | Low | NIST AC-8, STIG CISC-ND-000160 |
| R06 | Passwords stored encrypted | Medium | NIST IA-5, STIG CISC-ND-000620 |
| R07 | No plain enable password | High | NIST IA-5 |
| R08 | Every local user has a hashed secret | Medium | NIST IA-5 |
| R09 | AAA new-model enabled | High | NIST AC-3 |
| R10 | VTY idle timeout 10 minutes or less | Medium | NIST AC-12 |
| R11 | Console idle timeout 10 minutes or less | Medium | NIST AC-12 |
| R12 | NTP server configured | Medium | NIST AU-8 |
| R13 | NTP authentication enabled | Medium | NIST AU-8, STIG CISC-ND-001150 |
| R14 | No default SNMP community strings (public, private) | High | NIST IA-5 |
| R15 | SNMP communities are read-only | High | NIST AC-6 |
| R16 | Remote syslog host configured | Medium | NIST AU-4 |
| R17 | CDP disabled globally | Low | NIST CM-7 |
| R18 | VTY lines do not allow every protocol (`transport input all`) | High | NIST SC-8 |

Rules live in `baseline/rules.json`. Add a rule by adding an entry there.

## Webex setup

1. Create a bot at <https://developer.webex.com/my-apps>. Copy the bot token.
2. In Webex, create the space "L1 Support - Config Auditor" and add the bot to it.
3. Find the room id. Call `GET https://webexapis.com/v1/rooms` with the header `Authorization: Bearer <bot token>`. Copy the `id` of the space.
4. Put `WEBEX_BOT_TOKEN` and `WEBEX_ROOM_ID` in `.env`.
5. Run `python main.py audit --notify`.

The alert is sent only when drift is found. The same drift is not sent twice: the tool saves a fingerprint in `.audit_state.json` and stays quiet until the findings change. A compliant audit clears the fingerprint. Use `--force-notify` to resend.

## Testing

```
pip install -r requirements-dev.txt
python -m pytest -q
ruff check .
```

The tests are `unittest.TestCase` classes (201 tests). They need no device and no network. They use `unittest.mock` and the XML fixtures in `tests/fixtures/`:

- `running_compliant.xml` and `running_drift.xml`: hand-built to match the `Cisco-IOS-XE-native` 17.18.1 YANG model. The compliant one must pass every check and the drift one must fail.
- `sandbox_c8kv_17_15.xml`: a real `get-config` reply from the DevNet Catalyst 8000v (IOS XE 17.15), with secrets removed.
- `yang_library_rfc8525.xml` and `yang_library_rfc7895.xml`: YANG library replies, for reading the model revision.

`python main.py record` saves a new live reply to `reports/recorded.xml`. That folder is gitignored because a real reply contains password hashes and SNMP communities.

## Results on the real router

On 15 Dec 2026 we audited the DevNet **Catalyst 8000v Always On** router (IOS XE 17.15) over NETCONF, read-only:

- 26 checks against the golden baseline: 9 passed, 17 failed. High findings included the plain HTTP server being on (R03) and a plain `enable password` (R07).
- `audit --notify` sent the alert to the "L1 Support - Config Auditor" Webex space, with the fix for each failed check and the next steps for L1.
- Jenkins build #2 ran the same live audit, marked the build UNSTABLE because drift was found, and posted "Build #2 unstable" to Webex.
- **What the real router taught us:** IOS XE 17.15 lists its YANG 1.1 native model only in the YANG library, not in the NETCONF hello (RFC 7950 section 5.6.4), so the model revision first read as "None". The client now asks the RFC 8525 YANG library first, then RFC 7895 (#24).

The router is shared with other DevNet users and its configuration changes, so the live audit now uses `baseline/sandbox-baseline.json`, written for that router. `golden-baseline.json` stays the baseline for the tests and the offline demo. Screenshots of every step are in Appendix A of the project paper.

### Jenkins CI/CD

The `Jenkinsfile` runs these stages:

1. Checkout
2. Setup (venv and dependencies)
3. Lint (`ruff check .`)
4. Unit tests (JUnit and coverage reports)
5. Offline audit demo (drift fixture must exit 1, compliant fixture must exit 0)
6. Live audit (optional, runs when the `LIVE_AUDIT` parameter is on; uses `baseline/sandbox-baseline.json`; drift marks the build UNSTABLE, a NETCONF or config error fails it)

After the stages, Jenkins archives `reports/` and posts the build result to Webex with `python webex_notifier.py build ...`. Setup steps, credentials and the ngrok webhook are in [docs/JENKINS.md](docs/JENKINS.md).

## Project structure

```
.
├── main.py              CLI: menu, show, audit, record
├── ui.py                Rich tables, report export (json, csv, html)
├── netconf_client.py    NETCONF get-config with ncclient (read-only)
├── auditor.py           Baseline diff, rules engine, report
├── webex_notifier.py    Webex alerts and build notices
├── config.py            .env and environment settings
├── baseline/
│   ├── golden-baseline.json   YANG instance data (RFC 9195), for tests and the offline demo
│   ├── sandbox-baseline.json  Baseline for the DevNet sandbox router (live audit)
│   └── rules.json             Rules R01 to R18
├── yang/                Path list of Cisco-IOS-XE-native 17.18.1
├── tools/yang_paths.py  Regenerates the path list with pyang
├── tests/               Unit tests and fixtures/
├── docs/
│   ├── INTERFACES.md    Contract between modules
│   ├── JENKINS.md       Jenkins setup guide
│   └── SPRINT-LOG.md    Sprint planning, stand-ups and retrospective
├── Jenkinsfile
├── requirements.txt / requirements-dev.txt
└── .env.example
```

## Security notes

- The audit is read-only. The code never calls `edit-config`, `copy-config`, `delete-config` or `commit`.
- Secrets live only in `.env` (gitignored) or Jenkins credentials. They are never in code, tests, logs or reports.
- Secrets, password hashes and SNMP community names are masked as `***` in reports and alerts. The one exception is a forbidden value that is itself the problem, such as the community `public`, which is shown so L1 knows what to remove. The `not_in` check ignores case, so `PUBLIC` fails R14 too.
- `record` writes to `reports/`, which is gitignored, because a real reply contains secrets.
- `NETCONF_HOSTKEY_VERIFY` is `false` by default because the DevNet sandbox host key is not in `known_hosts`. Set it to `true` for any real device.

## Scope and limitations

- Cisco IOS XE only, using `Cisco-IOS-XE-native` 17.x paths.
- Tested on the DevNet Catalyst 8000v Always-On lab router (IOS XE 17.15), not on a production network. The audit is read-only and never fixes anything itself.
- CLI only. There is no web dashboard.
- One device per run.
- We cannot check the RSA key size through YANG, so no rule covers it.
- R01 documents the control more than it catches drift. On IOS XE 17.7 and later the YANG model only allows `ssh-version` 2.
- An `exec-timeout` set in seconds only (for example `0 30`) is reported as a fail.
- NTP servers configured by hostname or inside a VRF are not counted yet. Logging hosts in the VRF or transport lists are not counted either.
- Defaults: IOS XE leaves default values out of the running-config. A rule can carry a `default` value that is used when the leaf is missing (for example R01, R03, R10, R17). Without a default, a missing leaf stays "missing".

### Backlog

- Multi-device inventory
- OpenConfig models
- gNMI telemetry
- Dry-run remediation
- Webex Adaptive Card with acknowledge and escalate buttons
- NMDA intended datastore when IOS XE supports it

## References

- [RFC 6241 NETCONF](https://www.rfc-editor.org/rfc/rfc6241)
- [RFC 7950 YANG 1.1](https://www.rfc-editor.org/rfc/rfc7950)
- [RFC 8342 NMDA](https://www.rfc-editor.org/rfc/rfc8342)
- [RFC 9195 YANG instance data](https://www.rfc-editor.org/rfc/rfc9195)
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [Webex Messages API](https://developer.webex.com/docs/api/v1/messages)
- [ncclient](https://github.com/ncclient/ncclient)
- [Jenkins Pipeline documentation](https://www.jenkins.io/doc/book/pipeline/)
- [YangModels/yang, vendor/cisco/xe/17181](https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17181)
