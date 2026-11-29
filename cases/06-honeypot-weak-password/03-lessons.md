# 03 — Lessons: the numbers and what they mean

## The numbers

| Metric | Value |
|---|---|
| Time from arming to first probe | 3 h 27 min |
| Time to compromise (TTC) | **3 h 28 min** |
| Bots that logged in within 18 s of each other | 2 (LT and MD infrastructure) |
| Payload deployment time | ~3 seconds (fully scripted) |
| Commands recorded by auditd during the bot session | 655 execve events |
| Time from bot login to Telegram alert on my phone | < 60 s (rule 100300) |
| Miner activity during 2 h observation | none — C2 dead, bot dormant |
| Cost of the whole experiment | 4 EUR + one evening |

## What this proves (for anyone who still doubts)

1. **A weak password on the internet is not a risk, it's a timer.** Nobody
   "targeted" this box. It was found by routine scanning within hours, exactly
   like every forgotten VPS, NAS and router out there.
2. **Password `123` didn't even need brute force.** The first login attempt
   from the first bot succeeded. There was no failed-attempt storm before it —
   `123` is high enough in the dictionaries that the first try wins.
3. **The bot ecosystem is industrial.** Environment check, cloud-agent kill
   list, multi-arch payload, competitor eviction, persistence — three seconds
   of work, zero human involvement. These are assembly lines, not hackers
   in hoodies.
4. **Infected servers fight each other.** Renamed wget/curl, evicted cron
   jobs, three `shutdown` attempts — the box changed hands in a turf war I
   wasn't even part of.

## What worked in the detection setup

- **auditd execve logging was the star.** Every command, every second,
  attributable to the session. Without it I'd have a login event and a
  mystery. With it I have a screenplay.
- **The whitelist-based alert (100300) had zero false positives.** Owner IP
  excluded, everything else pages me. Simple rules on high-signal events
  beat complex rules on noisy ones.
- **Evidence discipline paid off.** Grabbing the full logs and binaries
  before touching anything meant the case survived the VPS rebuild.
  Capture first, clean later.

## What I'd do differently

- **Egress filtering on the honeypot itself.** The bot's payload download
  and C2 beacon both went out freely. An outbound allowlist would have
  neutered the implant while still recording the attempt — and would have
  removed the risk of the box attacking third parties from my rented IP.
  That's the main reason I shut the experiment down instead of waiting
  for the C2 to come alive.
- **Snapshot before, not just evidence after.** A provider snapshot taken
  at arming time would give a clean diff baseline for free.
- **The CPU alert never fired for real.** Correct behaviour (no mining
  happened), but it means rule 100301 is still untested against a live
  miner. Honeypot v2 problem.

## Honeypot v2 (planned)

- Different weak password (`qwerty` / `root:root`) to compare TTC across
  dictionary positions
- Egress allowlist (Wazuh + nothing else) from minute zero
- Provider snapshot at arming for instant rollback and clean diffs
- Longer observation with a honeynet-grade conscience: contain first,
  observe second

## The one-sentence version for the interview

"I put a weak-password VPS on the internet, it was compromised in 3.5 hours
by two Kinsing botnets, my lab recorded every command they ran, and I
published the timeline, the malware analysis and the samples."
