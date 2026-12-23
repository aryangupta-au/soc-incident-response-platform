# Response playbooks

Playbooks are structured data in `soc_ir/playbooks.py`, organised by the
NIST SP 800-61 phases: identify, contain, eradicate, recover, lessons.
The checklist engine tracks who completed each step and when; a run is
complete when every required step is done (optional steps may remain).

| Playbook | Category | Default severity | Focus |
|---|---|---|---|
| `phishing` | phishing | medium | Preserve evidence, purge mail, reset exposed credentials, check mailbox rules |
| `brute-force` | brute_force | high | Confirm pattern, check for successes, block sources, enforce MFA, reset passwords |
| `malware` | malware | high | Scope hunt, EDR isolation, block C2 indicators, rebuild, reset credentials |
| `ransomware-readiness` | ransomware | critical | Confirm encryption, declare major incident, isolate, protect backups, restore cleanly |

Guidance is defensive only. In Australia, significant incidents may also
need consideration of reporting via ACSC ReportCyber and any sector or
privacy obligations — the playbook prompts for that decision but does not
make it for you.

## Adding a playbook

Add an entry to `PLAYBOOKS` with unique step ids in phase order, then run
the tests: `validate_playbooks()` checks id uniqueness, known phases and
phase ordering.
