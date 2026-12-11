# Automated Network Configuration Auditor

A read-only auditor for Cisco IOS XE. It pulls the running-config over NETCONF using the `Cisco-IOS-XE-native` YANG model, compares it to a YANG-modelled golden baseline and a set of security policy rules (SSH only, no HTTP server, AAA, NTP, syslog, SNMP and more), shows the result in the terminal, exports a report, and alerts L1 support in Webex when it finds configuration drift. Capstone project for the Cisco DevNet Associate (DEVASC) course.

| Member | Role |
|---|---|
| Jerome N. Ancheta | Scrum Leader |
| Francis Iñigo B. Torres | Developer |
| John Patrick SD. Naborte | Developer |
| Elijah M. Dela Vega | Recorder |

Module contract: [docs/INTERFACES.md](docs/INTERFACES.md). Full README lands in `docs/readme`.
