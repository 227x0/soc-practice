# 03. Lessons: the numbers and what they mean

## The numbers

| Metric | Value |
|---|---|
| Time from first boot to the first scanner connection | under 1 minute (21:40:43 sshd up, 21:40:49 first foreign reset) |
| Time from arming to first post-arming probe | 45 min |
| Time to compromise (TTC) | **3 h 28 min** |
| Failed password attempts before `123` fell | 5 (bot #1, over ten minutes) |
| Bots that logged in within 18 s of each other | 2 (LT and MD infrastructure; only the second deployed a payload) |
| Payload deployment time | ~3 seconds (fully scripted) |
| Commands recorded by auditd during the bot session | 86 successful execve events (101 attempted, 15 failed) |
| Time from bot login to Telegram alert on my phone | < 60 s (rule 100300) |
| Observation window before evidence capture | ~14 minutes (snapshot at 01:43, VPS destroyed right after) |
| Malicious activity in that window | none: C2 unreachable, implant idle at 0.0 % CPU |
| Cost of the whole experiment | 4 EUR + one evening |

## What this proves (for anyone who still doubts)

1. **A weak password on the internet is not a risk, it's a timer.** Nobody
   "targeted" this box. It was found by routine scanning within a minute of
   first boot — before the honeypot was even armed — and compromised within
   hours, exactly like every forgotten VPS, NAS and router out there.
2. **There was no brute-force storm — a short dictionary run was enough.**
   Bot #1 tried five passwords over ten minutes and got in. `123` sits high
   enough in the dictionaries that it falls in the first handful of tries.
   The first version of this file claimed the password worked on the first
   attempt; the logs show otherwise, and the corrected version is less
   dramatic but true.
3. **The bot ecosystem is industrial.** Environment check, cloud-agent kill
   list, multi-arch payload, competitor lockout, persistence: three seconds
   of work, zero human involvement. These are assembly lines, not hackers
   in hoodies.
4. **Infected servers fight each other.** Renamed wget/curl mean the next
   bot to land on the box can't download its own payload: the first
   occupant locks the door behind itself.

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
  neutered the implant while still recording the attempt, and would have
  removed the risk of the box attacking third parties from my rented IP.
  That's the main reason I shut the experiment down after ~15 minutes
  instead of waiting for the C2 to come alive.
- **Snapshot before, not just evidence after.** A provider snapshot taken
  at arming time would give a clean diff baseline for free.
- **The CPU alert never fired for real.** Correct behaviour (the implant
  stayed idle), but it means rule 100301 is still untested against a live
  workload. Honeypot v2 problem.

## Honeypot v2 (planned)

- Different weak password (`qwerty` / `root:root`) to compare TTC across
  dictionary positions
- Egress allowlist (Wazuh + nothing else) from minute zero
- Provider snapshot at arming for instant rollback and clean diffs
- Longer observation with a honeynet-grade conscience: contain first,
  observe second

## The one-sentence version for the interview

"I put a weak-password VPS on the internet, it was found by scanners within
a minute and compromised in 3.5 hours by an XorDDoS bot, my lab recorded
every command it ran, and I published the timeline, the malware analysis
and the samples — including the corrections where my first conclusions
didn't survive verification."
