# SOC Practice #06. Honeypot: what a bot does to a weak-password VPS

> [!NOTE]
> Educational project on a disposable VPS. The weak password is intentional:
> the whole point is to observe real automated attacks in a controlled,
> expendable environment. Nothing here touches production systems.

> [!IMPORTANT]
> **Status: ✅ COMPLETE. Compromised 3 h 28 min after arming, evidence captured, VPS rebuilt.**
> Two bots within 18 seconds (only one deployed a payload), full payload deployment captured command-by-command,
> payload attributed to XorDDoS (corrected after initial misattribution; see 02).

A $4/month VPS with `root` / `123` exposed to the internet, wired into my home
SOC lab. When a bot breaks in, every command it runs lands in
Wazuh in near real time, and my phone buzzes.

## Why

"Use strong passwords" is advice everyone nods at and nobody feels. This case
makes it concrete: how fast does the internet find a weak SSH password, what
exactly does the bot do after login, and what would the damage look like on a
real server. The answer becomes a timeline with timestamps, not a slogan.

## Architecture

```mermaid
flowchart LR
    BOT[Internet bots<br/>port 22 scans] -->|ssh root/123| VPS
    subgraph VPS["Honeypot VPS 85.137.173.43 (disposable)"]
        A[Wazuh agent<br/>auditd execve + /etc/shadow watch<br/>CPU watchdog timer]
    end
    A -->|WireGuard tunnel<br/>outbound from home, no open ports| U1
    subgraph HOME["Home lab"]
        U1[u1: Wazuh manager<br/>rules 100300 / 100301] --> TG[Telegram alert<br/>to my phone]
    end
```

Design decisions worth noting:

- **WireGuard, not port forwarding.** The VPS agent reaches the Wazuh manager
  through a tunnel that the home side initiates *outbound*: no ports opened on
  the home router. On the home side, iptables on the tunnel interface allows
  only 1514/1515 (agent traffic) and drops everything else: a compromised
  honeypot must not become a bridge into the lab.
- **Disposable by design.** No reused credentials, no SSH keys to anywhere,
  nothing on the box worth stealing. After the case: rebuild from the
  provider's panel, done.
- **Full host telemetry.** auditd logs every `execve` and watches
  `/etc/shadow`; the agent ships journald (sshd, PAM, systemd), dpkg.log,
  FIM on system paths, and inventory deltas. When a bot lands, the whole
  kill chain is recorded: dictionary run → login → each command → payload
  download → persistence.

## Detection engineering

Two custom Wazuh rules do the alerting (in `local_rules.xml`):

| Rule | Level | Fires when |
|---|---|---|
| **100300** | 12 | SSH login success on the honeypot from any IP that is not mine (`if_sid 5715` + `srcip negate`) |
| **100301** | 12 | CPU busy ≥ 70% (a systemd timer on the VPS logs `CPU_ALERT` to journald, 10-min cooldown), the classic cryptominer signature |

A small zero-dependency Python service on the SIEM host polls the indexer for
these two rule IDs and pushes new hits to Telegram.

Two Wazuh gotchas burned into this setup (kept here for anyone repeating it):

1. `srcip` is a **static field**: `<field name="srcip" negate="yes">` fails
   with *"Field 'srcip' is static"* and takes down the whole ruleset. Use
   `<srcip negate="yes">…</srcip>`.
2. Filtering a rule by agent: `<field name="agent.name">` **silently never
   matches**. The working form is `<hostname>^agent-name$</hostname>`
   (anchored, or `web-1` also matches `web-10`).

## What happens next

1. ✅ First bot: **3 h 28 min** after arming (two bots, 18 s apart — the
   second deployed the payload; the first disconnected immediately and its
   family is unknown)
2. ✅ Full timeline captured from auditd + journald: [01-attack.md](01-attack.md)
3. ✅ Payload identified: modern XorDDoS variant with an embedded modular Go stage
   (attribution corrected after peer review; initial Kinsing call was wrong)
4. ✅ CPU rule stayed silent, which is correct: the implant stayed idle
   (C2 unreachable during the short capture window)
5. ✅ Lessons written, VPS rebuilt. Observation cut short on purpose:
   a live botnet node attacking third parties from my rented IP is where
   the fun ends and abuse complaints begin

## Files

| File | Content |
|---|---|
| `README.md` | this page: concept, architecture, detection |
| `01-attack.md` | ✅ the bot's timeline: 3 s deployment, cloud-agent kill list, turf war, IOCs |
| `02-malware-analysis.md` | ✅ payload dissection + attribution: XorDDoS with embedded Go platform (corrected) |
| `EVIDENCE.md` + `case06-evidence.zip` | ✅ full evidence package (live samples, password `infected`) for researchers |
| `03-lessons.md` | ✅ the numbers, what worked, what I'd do differently, v2 plans |

---

*Part of [soc-practice](https://github.com/227x0/soc-practice): SOC cases from
a home lab. Infrastructure details: [soc-lab](https://github.com/227x0/soc-lab).*
