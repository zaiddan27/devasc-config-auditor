# Module interfaces

This is the contract between our four modules. Each owner can build and test their module alone, because every other module is mocked in their tests. Don't change a signature here without telling the team in the Webex space and updating this file in the same PR.

| Module | Owner | Branch |
|---|---|---|
| `config.py`, test fixtures, skeleton | Jerome | `main` (first commit) |
| `netconf_client.py`, `Jenkinsfile` | Jerome | `feature/netconf-client`, `feature/jenkins-pipeline` |
| `auditor.py`, `baseline/` | Francis | `feature/audit-engine` |
| `webex_notifier.py` | John Patrick | `feature/webex-notifier`, later `docs/readme` |
| `ui.py`, `main.py` | Elijah | `feature/cli-ui` |

## Ground rules

- Python 3.11+. Runtime dependencies are only `ncclient`, `rich` and `requests` (see `requirements.txt`). Everything else comes from the standard library.
- Tests are `unittest.TestCase` classes in `tests/test_<module>.py`, the style of the NetAcad DEVASC lab "Create a Python Unit Test". We run them with `pytest` so Jenkins gets JUnit XML. **No test may touch the network.** Use the XML fixtures in `tests/fixtures/` and `unittest.mock`.
- The audit is **read-only.** The code never calls `edit-config`, `copy-config`, `delete-config` or `commit`.
- Secrets (device login, Webex token) come only from environment variables or a local `.env` file, which is gitignored. They never go in code, tests, logs or reports.
- `ruff check .` must pass.

## Data flow

```
main.py ── config.load_device_settings() ──► netconf_client.fetch_running_config() ──► FetchResult(xml, device)
   │                                                                                        │
   │                        auditor.load_baseline() + auditor.load_rules()                  ▼
   └──────────────────────► auditor.audit(xml, baseline, rules, device) ──► AuditReport ──► report.to_dict()
                                                                                             │
                     ui.render_running_config / ui.render_findings / ui.export_report ◄──────┤
                     webex_notifier.notify_if_drift(report_dict, webex_settings) ◄───────────┘
```

Modules talk to each other through the **report dict** below, not through each other's classes. `ui` and `webex_notifier` never import `auditor`.

## `config.py` (Jerome)

```python
class ConfigError(Exception): ...

@dataclass(frozen=True)
class DeviceSettings:
    host: str
    username: str
    password: str          # excluded from repr
    port: int = 830
    hostkey_verify: bool = False
    timeout: int = 30

@dataclass(frozen=True)
class WebexSettings:
    token: str | None      # excluded from repr
    room_id: str | None
    @property
    def enabled(self) -> bool: ...   # True when both are set

def load_dotenv(path: str | Path = ".env") -> None
    # Minimal KEY=VALUE parser. Skips blank lines and # comments, strips optional quotes,
    # never overrides a variable that is already set. Missing file: do nothing.
def load_device_settings(env: Mapping[str, str] | None = None) -> DeviceSettings
    # NETCONF_HOST, NETCONF_USERNAME, NETCONF_PASSWORD (required),
    # NETCONF_PORT (default 830), NETCONF_HOSTKEY_VERIFY ("true"/"false", default false),
    # NETCONF_TIMEOUT (default 30). Raises ConfigError naming every missing variable.
def load_webex_settings(env: Mapping[str, str] | None = None) -> WebexSettings
    # WEBEX_BOT_TOKEN, WEBEX_ROOM_ID (both optional)
```

## `netconf_client.py` (Jerome)

```python
NATIVE_NS = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
NATIVE_MODULE = "Cisco-IOS-XE-native"
AUDIT_SECTIONS: tuple[str, ...]   # top-level <native> children we pull, see "Audited paths"

class NetconfError(Exception): ...    # friendly message, never contains the password

@dataclass(frozen=True)
class DeviceInfo:
    host: str
    hostname: str | None              # from <native><hostname> in the reply
    native_revision: str | None       # e.g. "2025-07-01", from the hello, else from the YANG library (RFC 8525)
    capabilities: tuple[str, ...]

@dataclass(frozen=True)
class FetchResult:
    xml: str                          # the <data> reply as an XML string
    device: DeviceInfo
    fetched_at: str                   # ISO 8601 UTC, e.g. "2026-12-11T14:05:00Z"

def native_filter(sections: Iterable[str] = AUDIT_SECTIONS) -> str
    # Subtree filter: <native xmlns=NATIVE_NS><hostname/><ip/>...</native>
def parse_module_revision(capabilities: Iterable[str], module: str = NATIVE_MODULE) -> str | None
    # Reads "...?module=Cisco-IOS-XE-native&revision=2025-07-01..." and returns the revision.
def fetch_running_config(settings: DeviceSettings, sections=AUDIT_SECTIONS,
                         manager_factory=None) -> FetchResult
    # manager_factory defaults to ncclient.manager.connect; tests inject a fake.
    # Uses get_config(source="running", filter=("subtree", native_filter(sections))).
    # Wraps auth failure, SSH/connection errors, timeouts and RPC errors in NetconfError.
def save_fixture(result: FetchResult, path: str | Path) -> Path
    # Writes result.xml so we can record real device replies for the offline tests.
```

## `auditor.py` (Francis)

```python
SEVERITIES = ("High", "Medium", "Low")
MISSING: object                       # sentinel for "path not present"

@dataclass(frozen=True)
class Rule:
    id: str; title: str; path: str; check: str; expected: Any
    severity: str; controls: tuple[str, ...]; remediation: str
    default: Any = None               # value the device uses when the leaf is absent (IOS XE
                                      # omits defaults); None = absent stays MISSING
    sensitive: bool = False           # mask values in the finding, see "Secrets in findings"

@dataclass(frozen=True)
class Baseline:
    name: str
    modules: tuple[str, ...]          # e.g. ("Cisco-IOS-XE-native@2025-07-01",)
    content: dict                     # the <native> subtree as a dict (no namespace prefixes)

@dataclass(frozen=True)
class Finding:
    rule_id: str; title: str; severity: str
    status: str                       # "pass" | "fail"
    kind: str | None                  # "changed" | "missing" | "unexpected" | None when passed
    path: str; expected: Any; actual: Any
    controls: tuple[str, ...]; remediation: str

@dataclass
class AuditReport:
    device: dict; fetched_at: str; baseline: str; findings: list[Finding]
    @property compliant -> bool       # no failed findings
    def to_dict(self) -> dict         # the report dict below, JSON-serialisable

def xml_to_dict(xml: str) -> dict
    # Accepts a <data> reply or a bare <native>. Returns the children of <native> as a dict.
    # Namespaces stripped; an element with no children and no text becomes True (presence);
    # repeated sibling elements become a list; numbers stay strings.
def get_path(data: dict, path: str) -> Any
    # Slash path relative to <native>, e.g. "ip/ssh/ssh-version". Returns MISSING if absent.
    # If a list is met on the way, returns a list with the value from each element.
def load_baseline(path) -> Baseline   # RFC 9195 YANG instance-data JSON, see baseline/
def load_rules(path) -> list[Rule]    # baseline/rules.json
def check_model(device_revision: str | None, baseline: Baseline) -> Finding
    # Rule "R00": the device must advertise the YANG module revision the baseline was written for.
def diff_baseline(running: dict, baseline: Baseline) -> list[Finding]
    # Every leaf in the baseline must match the running config: "missing" or "changed".
    # Lists match on the key "name" (or "id") when the items are dicts, otherwise as sets.
def evaluate_rule(running: dict, rule: Rule) -> Finding
    # check is one of: "equals", "present", "absent", "nonempty", "max" (int <= expected),
    # "not_in" (no value in the expected list), "all_present" (every list item has the sub-path),
    # "between" (every value is an int with expected[0] <= value <= expected[1]).
    # Values from list traversal are flattened before checking, and "actual" in the finding is
    # the flattened, de-duplicated, sorted list (a single value stays a scalar).
def audit(running_xml: str, baseline: Baseline, rules: list[Rule],
          device: dict | None = None, fetched_at: str | None = None) -> AuditReport
```

## The report dict (shared contract)

`AuditReport.to_dict()` returns this shape, and `ui`, `webex_notifier` and the JSON export all rely on it. A copy lives in `tests/fixtures/sample_report.json`.

```json
{
  "device": {"host": "sandbox-iosxe-latest-1.cisco.com", "hostname": "cat8kv-ngo", "native_revision": "2025-07-01"},
  "fetched_at": "2026-12-11T14:05:00Z",
  "baseline": "NEVER GROW OLD golden baseline v1",
  "compliant": false,
  "summary": {"total": 18, "passed": 14, "failed": 4, "by_severity": {"High": 3, "Medium": 0, "Low": 1}},
  "findings": [
    {"rule_id": "R03", "title": "Plain HTTP server disabled", "severity": "High",
     "status": "fail", "kind": "changed", "path": "ip/http/server",
     "expected": "false", "actual": "true",
     "controls": ["CIS Cisco IOS XE 17.x Benchmark", "NIST SP 800-53 CM-7"],
     "remediation": "no ip http server"}
  ]
}
```

`by_severity` counts **failed** findings only. `expected` and `actual` are JSON values (strings, numbers, booleans, lists or `null`).

## `webex_notifier.py` (John Patrick)

```python
MESSAGES_URL = "https://webexapis.com/v1/messages"
MAX_MARKDOWN = 7000                   # bytes (UTF-8); Webex allows 7439. Longer alerts are cut and end with "... and N more"

class WebexError(Exception): ...      # never contains the token

@dataclass(frozen=True)
class NotifyResult:
    sent: bool; reason: str           # "sent", "compliant", "duplicate", "disabled"
    message_id: str | None = None

def format_alert(report: dict) -> str
    # Markdown for L1 support: device, time, failed count by severity, one line per failed
    # finding (severity, rule, expected vs actual, remediation), and what to do next
    # (ITIL-style: acknowledge, apply the fix or escalate to L2).
def send_message(token: str, room_id: str, markdown: str, *, session=None,
                 max_retries: int = 3, sleep=time.sleep) -> dict
    # POST {"roomId", "markdown"} with "Authorization: Bearer <token>", timeout 10 s.
    # 429: wait Retry-After seconds and retry. 401/403/404: WebexError with a clear hint.
def fingerprint(report: dict) -> str
    # sha256 over the sorted (rule_id, actual) pairs of failed findings.
def notify_if_drift(report: dict, settings: WebexSettings, *, state_path=".audit_state.json",
                    force: bool = False, session=None) -> NotifyResult
    # Sends only when the report is not compliant and its fingerprint differs from the last
    # alert (stops the same drift from spamming L1). Saves the fingerprint after a send.
def format_build_message(status: str, job: str, build_number: str, commit: str,
                         author: str, url: str, passed: int | None = None,
                         failed: int | None = None) -> str
# CLI for Jenkins:  python webex_notifier.py build --status SUCCESS --job ... --build ... \
#                   --commit ... --author ... --url ... [--junit report.xml]
#   reads WEBEX_BOT_TOKEN / WEBEX_ROOM_ID from the environment; exits 0 even if Webex is down
#   (a chat outage must not fail the build), printing a warning instead.
```

## `ui.py` and `main.py` (Elijah)

```python
# ui.py
def render_running_config(running: dict, device: dict, console=None) -> None
    # rich: device panel + one table row per audited section with its key settings.
def render_findings(report: dict, console=None) -> None
    # rich: summary panel (COMPLIANT green / DRIFT DETECTED red), then a table of
    # findings sorted by status then severity. Colours: High red, Medium yellow, Low cyan, pass green.
def export_report(report: dict, fmt: str, out_dir: str | Path = "reports") -> Path
    # fmt in {"json", "csv", "html"}; file name audit-<hostname or host>-<YYYYmmdd-HHMMSS>.<ext>.
    # HTML is one self-contained file with every value escaped.
```

```text
main.py
  python main.py                       interactive menu: 1 Show running-config, 2 Run audit,
                                       3 Run audit + alert Webex, 4 Export last report,
                                       5 Record a fixture, 0 Exit
  python main.py show    [--offline FILE]
  python main.py audit   [--offline FILE] [--baseline FILE] [--rules FILE]
                         [--notify] [--force-notify] [--export json,csv,html]
                         [--out-dir DIR] [--revision REV] [--failed-only]
  python main.py record  --out FILE
Exit codes: 0 compliant, 1 drift found, 2 error (bad config, NETCONF failure, bad file).
--offline reads a saved XML reply instead of connecting (used by Jenkins and the tests).
--revision sets the device's Cisco-IOS-XE-native revision for offline runs (a saved reply has no
  hello capabilities). Without it, check R00 fails. Jenkins passes the baseline's revision.
--out-dir is the export folder (default "reports"). --failed-only hides passed rows in the table.
```

## Decisions after the YANG check (11 Dec 2026)

These settle the questions raised when the paths were checked against `Cisco-IOS-XE-native` 17.18.1.

1. **Absent leaves and defaults.** IOS XE reports configured values only, so a missing leaf often means "the default". A rule with `default` set treats an absent leaf as that value. Examples: `ip/ssh/ssh-version` has default `"2"`, so absent passes. `ip/http/server` has default `"true"`, so absent means the HTTP server is on and fails `equals "false"`. `cdp/run-enable` has no default (some platforms change it), so it is checked with `not_in ["true"]` and absent passes.
2. **Exec timeout.** `exec-timeout 0 0` means "never". Rules use `between [1, 10]` on `.../exec-timeout/minutes`, with `default` 10. Known limitation: a timeout set in seconds only (for example `0 30`) is reported as a fail.
3. **Values are strings.** `xml_to_dict` keeps the text, so booleans are `"true"`/`"false"` and numbers are strings. `max` and `between` convert to `int`, and a value that isn't a number is a fail, not a crash.
4. **Baseline-diff findings** get `rule_id` `"BL:<path>"` (for example `BL:ntp/server/server-list`), title `"Baseline: <path>"`, severity `Medium`, and controls `["NIST SP 800-53 CM-2", "NIST CSF 2.0 PR.PS-01"]`. R00 stays the model-revision check.
5. **Secrets in findings.** (Masking is decided by the **leaf name**, the last path segment, or `Rule.sensitive`. Matching the whole path would wrongly mask `snmp-server/community-config/permission` or `service/password-encryption`.) SNMP community names, secrets, password hashes and keys are credentials. Any finding whose rule is `sensitive`, or whose path contains `secret`, `password`, `community`, `key` or `md5`, shows `"***"` instead of the value. The one exception is a value that is itself the problem: a forbidden value from a `not_in` list, such as `"public"`, is shown so L1 can act. The rule is enforced in `auditor` (one place), so `ui`, exports and Webex can never leak what they never receive.
6. **AUDIT_SECTIONS** = `("version", "banner", "service", "hostname", "enable", "username", "ip", "cdp", "logging", "aaa", "snmp-server", "line", "ntp")`.

7. **`check` in findings.** Every finding dict also has `"check"`, placed after `"status"`: the rule's check type, `"model"` for R00 or `"baseline"` for `BL:` findings. `ui` and `webex_notifier` use it to write a readable expected value, for example `not: telnet, all` or `1–10`. The JSON export keeps the raw values.
8. **R18** covers `transport input all` (`line/vty/transport/input/all` must be absent), which R02 alone would let through.

9. **Pre-push review (11 Dec 2026).**
   - Every error that isn't drift exits 2: malformed XML, an unreadable file, ncclient errors, and anything unexpected. Exit 1 always means "drift found", so Jenkins can trust it.
   - A failed Webex alert prints a warning and keeps the audit's exit code.
   - `cdp/run-enable` uses default `"true"`, the base model default; only a platform deviation changes it. An absent leaf therefore fails R17.
   - `not_in` compares strings case-insensitively, so `PUBLIC` fails R14 too.
   - `nonempty` fails on an empty element.
   - `record` saves to `reports/recorded.xml` by default. `reports/` is gitignored, because a real reply contains password hashes and SNMP communities.
   - Rule and baseline paths are checked against the path list generated from the YANG model (`yang/cisco-xe-17181-native-paths.txt`, built by `tools/yang_paths.py` with pyang). A typo in a rule fails the tests.

## Audited paths

The skeleton commit fills this in after checking each path against the published `Cisco-IOS-XE-native` YANG model. Rule paths in `baseline/rules.json` must use exactly these paths.

**Model used:** IOS XE 17.18.1, `Cisco-IOS-XE-native` revision **2025-07-01** (the newest 17.x folder in [YangModels/yang `vendor/cisco/xe/17181`](https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17181)). Every path below was checked three ways: in the YANG source, in the pyang tree Cisco publishes for [17.18.1](https://github.com/CiscoDevNet/cisco-ios-xe-openapi-swagger/tree/main/releases/17.18.1/yang-trees), and against real `get-config` replies from IOS XE 16.9, 17.3 and the DevNet Cat8000V sandbox (17.9). Both fixtures in `tests/fixtures/` pass a script that checks every element and its `xmlns` against the 17.18.1 tree.

Source files: [Cisco-IOS-XE-native.yang](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-native.yang) and its submodules [-ip](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-ip.yang), [-line](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-line.yang), [-logging](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-logging.yang) (same namespace as native), plus the augmenting modules [-http](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-http.yang), [-aaa](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-aaa.yang), [-ntp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-ntp.yang), [-snmp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-snmp.yang), [-cdp](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-cdp.yang) and [-cdp-deviation](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17181/Cisco-IOS-XE-cdp-deviation.yang) (own namespace, so their elements carry a different `xmlns`, e.g. `<http xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-http">`).

```python
AUDIT_SECTIONS = ("version", "banner", "service", "hostname", "enable", "username",
                  "ip", "cdp", "logging", "aaa", "snmp-server", "line", "ntp")
```

`version` is not audited; it is the IOS XE release string (e.g. `17.18`), handy for the device panel and for explaining R00. A subtree filter on a container also returns the children that other modules augment into it, so `<ip/>` brings back `ip/http` and `<aaa/>` brings back `aaa/new-model`.

| Item | Path (relative to `native`) | YANG source | Notes |
|---|---|---|---|
| Hostname | `hostname` | native: `leaf hostname` (string) | Plain string. |
| Login banner | `banner/login/banner` | native: `container banner/login`, `grouping banner-grouping` → `leaf banner` | String; the CLI delimiter is not stored. Absent when there is no login banner (the whole `<banner>` disappears if no banner type is set). |
| SSH version 2 | `ip/ssh/ssh-version` | Cisco-IOS-XE-ip (submodule): `container ip/ssh`, `leaf ssh-version` (enum `2`, default `2`) | Since 17.7 (rev 2021-11-01). The old `ip/ssh/version` (uint8) is **obsolete** in 17.18. The 17.9 sandbox reports both; older 16.x/17.3 devices only `ip/ssh/version`. |
| VTY transport input | `line/vty/transport/input/input` | Cisco-IOS-XE-line (submodule): `list vty` (key `first`, plus `last`), `grouping transport-input-grouping` → `choice input-protocol` | `input` is a **leaf-list**: `transport input ssh` → `<input><input>ssh</input></input>`; `ssh telnet` → two `<input>` siblings (becomes a list). `transport input all` is a different leaf: `line/vty/transport/input/all` (empty/presence), `none` is `.../input/none`. Usually two vty entries (0-4, 5-15), so `get_path` returns one value per entry. Default is `ssh`. |
| VTY exec-timeout | `line/vty/exec-timeout/minutes`, `.../seconds` | Cisco-IOS-XE-line: `container exec-timeout`, `leaf minutes` (default 10), `leaf seconds` (default 0) | uint32 as string. **`0 0` means never time out**: a plain `max 10` check passes it, so the rule must also reject `0`. |
| Console exec-timeout | `line/console/exec-timeout/minutes`, `.../seconds` | Cisco-IOS-XE-line: `list console` (key `first`, `max-elements 1`) | Only one console, so `get_path` returns a single value, not a list. The 17.9 sandbox ships `exec-timeout 0 0` on the console. |
| HTTP server | `ip/http/server` | Cisco-IOS-XE-http (augments `/native/ip`): `container http`, `leaf server` (**boolean, default true**) | Not a presence leaf. `no ip http server` → `<server>false</server>`. Rule: `equals "false"`; absent means the default, i.e. enabled. |
| HTTPS server | `ip/http/secure-server` | Cisco-IOS-XE-http: `leaf secure-server` (boolean, default true) | Same pattern as `server`. |
| Password encryption | `service/password-encryption` | native: `container service`, `leaf password-encryption` (type empty) | Presence: `<password-encryption/>` → `True`. Absent when off. |
| Enable secret | `enable/secret/type`, `enable/secret/secret` | native: `container enable/secret`, `leaf type` (enum 0/4/5/8/9), `leaf secret` | Type `9` = scrypt. |
| Enable password | `enable/password/secret` (container `enable/password`) | native: `container enable/password` uses `password-07-grouping` (`type` 0/6/7, `secret`) | Should be absent; check `enable/password` with `absent`. |
| Local users | `username` (list), `username/name`, `username/privilege`, `username/secret/encryption`, `username/secret/secret` | native: `list username` (key `name`), `container secret` (`encryption` 0/5/8/9, `secret`); plain passwords live in `username/password/password` | `all_present` on `username` with sub-path `secret/secret`. |
| AAA new-model | `aaa/new-model` | Cisco-IOS-XE-aaa (augments `/native/aaa`): `grouping config-aaa-grouping` → `leaf new-model` (type empty) | Presence; element is `<new-model xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-aaa"/>`. |
| NTP servers | `ntp/server/server-list/ip-address` | Cisco-IOS-XE-ntp (augments `/native/ntp`): `container server`, `list server-list` (key `ip-address`) | Hostname-based servers go to `ntp/server/ip/host-name` instead; VRF servers to `ntp/server/vrf/server-list`. Our baseline uses IP addresses. |
| NTP authenticate | `ntp/authenticate` | Cisco-IOS-XE-ntp: `leaf authenticate` (type empty) | Presence. Keys: `ntp/authentication-key` (key `number`, `md5-cfg` or `hmac-sha2-256`, `encryption-type`), `ntp/trusted-key/number`, per-server `ntp/server/server-list/key`. |
| SNMP community | `snmp-server/community-config/name`, `snmp-server/community-config/permission` | Cisco-IOS-XE-snmp (augments `/native/snmp-server`): `list community-config` (key `name`), `leaf permission` (enum `ro`/`rw`, default `ro`) | The older `snmp-server/community` list with `RO`/`RW` empty leaves is **obsolete**. Whole `<snmp-server>` is absent when SNMP is off. |
| Logging host | `logging/host/ipv4-host-list/ipv4-host` | Cisco-IOS-XE-logging (submodule): `container logging/host`, `list ipv4-host-list` (key `ipv4-host`) | `logging host X transport ...` lands in `ipv4-host-transport-list`, VRF hosts in `ipv4-host-vrf-list`, IPv6 in `ipv6/ipv6-host-list`. |
| CDP run | `cdp/run-enable` | Cisco-IOS-XE-cdp (augments `/native/cdp`): `leaf run-enable` (**boolean**, default true; Cisco-IOS-XE-cdp-deviation changes the default to false on some platforms) | Not presence, not `<cdp><run/>`: the old `leaf run` (empty) is **obsolete**. `no cdp run` → `<run-enable xmlns="...Cisco-IOS-XE-cdp">false</run-enable>`. Rule: `not_in ["true"]` so an absent leaf (default false) also passes. |

Value format: `xml_to_dict` keeps every leaf as text, so booleans arrive as the strings `"true"`/`"false"` and numbers as strings (`"10"`); only empty/presence leaves become `True`.

Not confirmed (could not be checked without a live 17.18 device):

- **Defaults in replies.** IOS XE advertises `with-defaults` basic-mode `explicit`, so a leaf only appears if it was set. Whether `snmp-server community X RO` reports `<permission>ro</permission>` (the default) or omits it, and whether `ip ssh version 2` still shows up when it equals the default, needs a recording from a real device (`python main.py record`).
- **Which release the sandbox runs today.** The fixtures follow 17.18.1. If `sandbox-iosxe-latest-1` reports an older `Cisco-IOS-XE-native` revision, R00 fails by design and we re-record the baseline. On a pre-17.7 device SSH is at `ip/ssh/version`.
- **Order of elements.** Fixtures follow schema order, as the real replies do; the audit must not depend on order anyway.
