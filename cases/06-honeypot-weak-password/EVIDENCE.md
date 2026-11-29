# Evidence package: Case 06 honeypot

> [!WARNING]
> `case06-evidence.zip` contains **live malware** (XorDDoS implant
> binaries). It is stored as a password-protected archive, the standard
> industry practice for sharing samples.
>
> - **Archive password:** `infected`
> - **Archive sha256:** `80e1d329c7d028a8aae4abd07bc504d4b1bcdd9529702d6d2acb824cc5ac7e11`
> - Privacy note: the honeypot owner's home IP is redacted as `<OWNER_IP_REDACTED>`
>   in the log files. Attacker/C2 infrastructure IPs are untouched.
> - Do NOT extract on a machine you care about. Analysis VM, no network,
> or don't extract at all: the hashes and behavioural log below are usually
> all you need.

## Contents (see `MANIFEST.sha256` inside for per-file hashes)

| File | Description |
|---|---|
| `vynhnctmmd` | Main implant. ELF32 i386 static, UPX-packed (corrupted header), Go. sha256 `03b8fa3c25f59d9f02657db3fe71295978bbc3eb1930c23615cd62eb7f1ab98c` |
| `libudev.so` | Second implant posing as a system library. sha256 `4b731cca640b219d28fb2cfba1cc043a5f3085a6ae709dd7009e43682c7cd8c5` |
| `wget_renamed.bin` / `curl_renamed.bin` | The host's own wget/curl, renamed by the bot to block competing botnets |
| `initd_vynhnctmmd.txt` | Persistence init script (S90 links in all runlevels) |
| `audit_full.log` | Complete auditd log: the bot's session recorded syscall-by-syscall |
| `journal_since_armed.log` | journald from VPS first boot (21:40) to evidence capture (~01:43) |
| `root_bash_history.txt` | Root history: three `shutdown -h now` lines, no timestamps, no matching execution in auditd. Origin unknown, not attributable to the bot |
| `live_state.txt` | Live snapshot at capture: sockets, process tree, interfaces, rc links |

## Chain of custody

Captured 2026-11-29 ~01:43 UTC from the honeypot (85.137.173.43, now wiped)
straight to the analysis VM over SFTP. The archive was created on the honeypot
itself; the sha256 above was verified at every transfer hop. The VPS was
destroyed after capture.

## For researchers

If you're tracking this XorDDoS deployment wave and want the samples or the
raw logs, open an issue in this repository, happy to share. The only C2 observed
in the captured state (`141.98.10.192:1527`) was unreachable at capture time;
if you see this implant calling home successfully anywhere, I'd genuinely like
to hear what it does next.
