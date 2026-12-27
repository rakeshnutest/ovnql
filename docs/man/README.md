# ovnql man pages

Previews: `man -l docs/man/ovnql.1` (local, no install). Installed: `sudo cp docs/man/*.1 /usr/local/share/man/man1/ && mandb`.

| Page | Command |
|------|---------|
| ovnql.1 | Top-level + global options (`ovnql man show sar` routes here for SAR) |
| ovnql-show.1 | `man show` — generic show family (distinct from `man show ports`/`man show sar`) |
| ovnql-show-ports.1 | `man show ports` — OVN logical ports (distinct) |
| ovnql-show-sar.1 | `man show sar` — SAR family; needs ≥2 variables e.g. `--host IP --iface IFACE` (distinct) |
| ovnql-show-link-saturation.1 | `show link saturation` (SAR %ifutil) |
| ovnql-show-link-saturation-fail.1 | `show link saturation fail` (critical/warning only + LLDP) |
| ovnql-show-tcp-loss.1 | `show tcp loss` (TCP retrans/drop) |
| ovnql-show-ping-loss.1 | `show ping loss` (ICMP/ping loss) |
| ovnql-show-latency.1 | `show latency` (asymmetry/drop) |
| ovnql-show-latency-fail.1 | `show latency fail` (latency critical/warning + LLDP) |
| ovnql-verify-acl.1 | `verify acl <src> <dst>` |
| ovnql-show-port-set.1 | `show port_set` |

Source: forest.py leaves → handlers/*.py. Full narrative in docs/info/manual.md.
