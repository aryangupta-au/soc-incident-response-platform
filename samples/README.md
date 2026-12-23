# Samples

`synthetic_incidents.json` contains fictional example payloads for
`POST /api/v1/incidents`. All records are synthetic: IP addresses come
from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and domains use `example.*`, so nothing refers to a real
organisation or host.

Prefer the built-in seed command for a full demo (incidents + IOCs +
playbook runs + timeline):

```bash
python -m soc_ir --db demo.db seed
```
