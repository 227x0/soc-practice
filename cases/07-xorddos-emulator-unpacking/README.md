# The bot that outsmarted my tools

### Unpacking a modern XorDDoS with a homemade CPU emulator, and getting my own attribution wrong on the way

---

At 01:28 UTC on November 29th, my phone buzzed. A stranger had just logged
into my honeypot as root. Password: 123. I wrote about the catch in
[case 06](https://github.com/227x0/soc-practice/tree/master/cases/06-honeypot-weak-password):
two bots within 18 seconds, a full payload deployment in three seconds,
every command recorded by auditd. That story ended with a packed binary on
my desk and a simple plan: unpack it, see what's inside, write it up.

The binary had other plans.

> **How this was done, upfront.** I directed AI systems through this whole
> investigation and I'm stating it plainly because it's the point, not a
> disclaimer. One AI (Kimi) worked with me as the hands: it built the CPU
> emulator, wrote the pclntab parser, ran the extraction pipeline. A second
> AI (Claude) worked as the peer reviewer: it attacked my conclusions,
> caught a wrong malware family attribution and a real bug in the emulator.
> I set the direction, verified every claim against evidence, and made the
> final calls. AI-assisted reverse engineering with a human in charge is a
> skill, and this case is a demonstration of it.

## The sample that wouldn't open

The file was `vynhnctmmd`, ten random lowercase letters, sitting in
`/usr/bin` on my compromised VPS. UPX-packed, the strings said so itself.
Fine, I thought, `upx -d`, thirty seconds, done.

```
$ upx -d vynhnctmmd
upx: vynhnctmmd: NotPackedException: not packed by UPX
```

Not packed, says the tool, looking at a file that announces its own packer
in plaintext. The packer authors had stripped the ELF section table
entirely. UPX identifies its own files partly by section names, `UPX0` and
`UPX1`, and with no sections at all, the official unpacker just shrugs. I
tried UPX 4.2.4, then the fresh 5.0.1 release. Same answer. I rebuilt the
section headers by hand, carefully placing `UPX0` and `UPX1` where the
loader expected them. Still refused. The format inside had been tampered
with beyond the section trick.

Then unipacker, the go-to emulation-based unpacking framework. It took one
look and informed me it only supports Windows executables.

Two industry-standard tools, zero progress. The malware authors had
specifically engineered their packing so the lazy path fails.

Fine. If the tools won't unpack it, I'll make the malware unpack itself.

## Building a lie for the malware to live in

The idea is simple to say and fiddly to do. A packed binary's whole job is
to decompress itself into memory and jump into the fresh code. If I run the
binary inside a CPU emulator and fake the operating system underneath it,
it will happily unpack itself, and I can photograph the memory at the
moment it jumps.

I used Unicorn, a CPU emulation engine, and wrote the harness in Python.
The malware thinks it runs on Linux. In reality every "system call" it
makes lands in my Python code, which politely pretends to be the kernel.

The first version was forty lines: map the binary's segments into emulated
memory, point the instruction pointer at the entry, run. It died after 391
instructions with a CPU exception.

The autopsy taught me the first lesson of emulation: a process is not just
code. The real Linux kernel hands every new process a stack pre-loaded
with arguments, environment variables, and a structure called auxv, a list
of facts like "the page size is 4096" and "your program headers live at
this address". Packed binaries read auxv. Mine was reading uninitialized
zeros, concluding nonsense, and wandering off a cliff. I built a proper
fake stack, argc, argv, envp, auxv and all.

Version two ran further and died on `int 0x80`, the instruction x86 Linux
uses to call the kernel. Of course. The unpacker stub needed real services:
memory allocation, protection changes. So I started answering. My Python
kernel grew syscall by syscall:

```python
if eax == 192:   # mmap2
    ret = do_mmap(ebx, ecx)
elif eax == 45:  # brk
    ret = bump_pointer
elif eax == 4:   # write
    ret = count
```

Fifty-one thousand instructions in, the trace showed something beautiful:

```
memfd_create(name=... flags=0x10) -> fd 100
mmap(addr=0 len=0xf85 prot=RW fd=100)
memfd write #1: len=0xf85
mmap(addr=0x20000000 len=0xf85 prot=RX flags=MAP_FIXED fd=100)
```

The stub created an anonymous in-memory file, a memfd, wrote exactly 3,973
bytes into it, remapped that region read-execute, and jumped in. This is
the modern fileless trick: no unpacked payload ever touches a disk. The
antivirus that scans files sees nothing, because there is no file.

Seventy-three million instructions later my emulator photographed the
memory: 6.5 megabytes of freshly unpacked code and data. I had my image.

Except, as I would learn later, I had photographed it slightly wrong, and
a reviewer would catch that. Patience.

## What's inside: a Go program from the future

The unpacked image was full of readable strings, and the strings told
stories. First surprise: this was a Go binary, and not just any Go.
Buried in the runtime metadata was the version string: **go1.26.1**. Whoever
built this malware compiled it with a toolchain released weeks before the
attack. This is not a dusty 2019 botnet binary circulating in a kit. This
is actively developed software, built fresh.

GoReSym, the standard tool for recovering function names from stripped Go
binaries, choked on the too-new format. So I wrote a parser for the Go
1.20+ pclntab structure myself, following the format documentation: read
the header, walk the function table, resolve name offsets. Out came the
complete map: **6,859 functions across 744 source files**.

Most were Go standard library. But 33 functions belonged to the malware's
own module, and the module path made me laugh out loud:

```
example.com/read-remote-text
```

Whoever wrote this left the default Go module name in place, and the
package name they chose describes the malware's job with disarming honesty:
it reads remote text. The internal packages laid out the architecture:

| Package | Functions | Role |
|---|---|---|
| `internal/sourceconfig` | Read, URLs | fetches configuration from remote URLs |
| `internal/textcrypto` | Decrypt, ExtractCiphertext, extractTaggedValue, newAEAD | decrypts config hidden inside text |
| `internal/updater` | Manifest.EnabledPrograms, Program.Select, Install, validateELF, IsNewer | a modular plugin platform |
| `internal/dnsshm` | EncodePlaintext, writeDomainAt | a shared-memory bridge |

The `updater` package deserved a second look. This wasn't a single-purpose
bot. It was a platform: a manifest listing "programs", version comparison,
download validation, ELF sanity checks, a cache with integrity
verification. The operator can push any module to infected machines, a
miner today, a proxy tomorrow, a scanner next week. The binary on my desk
was a loader with ambitions.

## The dead drops

The `sourceconfig` URLs, extracted from the binary, were the cleverest
part:

```
https://twilight-mountain-dacb.goto2022.workers.dev/
https://gist.githubusercontent.com/moldave/60647718ef.../config.txt
https://api.jsonbin.io/v3/b/6ac53911ac6210605a1a02e1
http://0xdeadbeefcafebabe.com/config.txt
```

No bulletproof hosting. No suspicious domains. A Cloudflare Worker, a
GitHub Gist, a JSONBin paste. If a defender blocks `workers.dev` or
`gist.githubusercontent.com`, they break half the internet's developers.
This is the dead-drop resolver pattern, and it makes the botnet's
configuration infrastructure nearly unblockable.

I checked all four, carefully, read-only, from the lab. Every one answered
with the same two words: **Hello World**. The GitHub account `moldave`
told its own story through the API: created October 6th, 2026, profile
filled in 29 seconds later, the config gist pushed two minutes after that,
and then silence. A throwaway identity created for one purpose. The
fallback domain `0xdeadbeefcafebabe.com`, yes, really, was registered on
October 30th, one year, minimum commitment.

The infrastructure was staged a full month before the campaign knocked on
my honeypot. The "Hello World" pages mean the operation is idling, or that
it serves real configuration selectively, by IP or User-Agent. I can't
tell which, and I say so rather than guess.

## The crypto scheme, mapped

The second AI working with me on this investigation, acting as a reviewer,
took apart `textcrypto` statically and returned the full scheme:

- Config blocks live between `[TEXTENC_BEGIN]` and `[TEXTENC_END]` tags
- Prefix `textenc:v1:`, then Base64
- Inside: a 16-byte salt, then AES-GCM: 12-byte nonce, ciphertext,
  16-byte tag
- The key comes from PBKDF2-SHA256, 600,000 iterations
- A 44-character password candidate is embedded in the binary and was
  recovered. I'm not publishing it yet: if it is correct, it can decrypt
  live operator configs, and that capability belongs in a disclosure
  conversation with a CERT first, not in a blog post

One honesty note: the password candidate has **not been verified against
real ciphertext** — no live encrypted config has been observed to test it
on. The scheme is fully mapped; "the crypto is solved" would overstate it
until a real config actually decrypts.

One embedded error string gave the game away about the operator's tooling:
*"Invalid ciphertext format: expected textenc:v1:; generate the TXT
content with the encryption program first."* They have a dedicated program
that encrypts configs into these tagged text blocks. An assembly line, not
a garage project.

## The mistake

Here is the part I almost didn't publish, and then decided was the most
valuable part.

My first analysis, published in case 06, attributed this malware to
Kinsing, a well-known cryptojacking botnet. The behavior matched
beautifully: killing Alibaba and Tencent cloud security agents, evicting
competing miners from cron, renaming wget and curl so rival bots couldn't
download payloads. I wrote "high confidence" and hit publish.

A reviewer, the second AI system going over my evidence with fresh eyes,
pushed back. The behavioral playbook, it noted, is shared across half the
Chinese botnet ecosystem. And buried in my own data were markers pointing
elsewhere. Specifically:

- The string `BB2FA36AAA9541F0`, repeated **58 times** in the unpacked
  image. That is the documented XorDDoS XOR key, published by Cisco Talos
  in April 2025, used by the family since 2014.
- `/etc/cron.hourly/gcc.sh`, reinstalled every three minutes. The
  signature XorDDoS persistence mechanism, documented for a decade. I had
  interpreted it as "evicting a competitor's cron job". It was the
  malware's own installer, idempotently rewriting itself.
- `/lib/libudev.so`, the fake library path. Trend Micro's XorDDoS family
  description lists it verbatim.
- The ten-random-letter process name. Documented XorDDoS naming.
- And the kicker: when the sample had briefly touched my Windows host
  during evidence handling, Defender had flagged it as
  `Trojan:Linux/Xorddos.A`. I had dismissed that as a fuzzy ML label.

Five hard markers, all pointing one way, and I had walked past every one
of them because the behavioral story was so tidy. I cross-checked against
the public reporting, Talos, Trend Micro, Microsoft, and corrected the
attribution everywhere, with the correction left visible in the repo.
Behavior is a hint. Markers are attribution. An antivirus verdict is a
signal, not noise.

## The reviewer reviews the reviewer

The collaboration cut both ways. When I claimed my emulator had found the
"original entry point" of the unpacked code, the reviewer checked and
found zeros at the address. When I claimed the native host's code was
"fully available" in my dump, the reviewer measured and found the
executable segment mostly empty, a 4 KB stub in 99 KB of space. And it
caught a real bug in my emulator: on 32-bit x86, the `mmap2` syscall
passes the file descriptor in the EDI register, and my code read it from
EDX. Wrong register, wrong mappings, silently.

The fix taught me the deepest lesson of the whole exercise. With the ABI
corrected, the emulation produced the identical memory image. Why? Because
the file the stub writes into the memfd is not a memory layout at all. It
is the **unpacked payload as a file image**, byte for byte, ready to be
executed through the memfd. I ran `readelf` on my "memory dump" and it
parsed as a perfect ELF: 8 program headers, valid segments.

But honesty cuts here too, in both directions. The file image gives me the
**inner Go binary intact** — everything in the sections above stands. The
**outer native host is only partially recovered**: its executable segment
is mostly unpopulated, about 4 KB of real code in a 99 KB region. So "the
dump is the unpacked XorDDoS" is true for the Go engine and not yet true
for the native body. That part is still inside the matryoshka.

Two analysts, one human-directed pipeline. Several conclusions did not
survive being attacked by the other side — and those corrections are the
most valuable part of this article, so they stay visible.

## The loader's last trick

The instrumented run, with every syscall logged, caught the launch
sequence end to end. The 3,973-byte loader that the stub writes into the
memfd begins executing, and its first meaningful act is to call
`open()` on a path whose string sits right there in its body:

```
/proc/self/exe
```

The loader re-opens its own original file and reads itself, pulling the
main payload out of its own packed body. A matryoshka: the packed file
contains a stub, the stub unpacks a loader, the loader reaches back into
the original file for the real payload. My emulation stops at that open,
because faithfully faking `/proc/self/exe` needs one more layer of
pretense that the next iteration of the harness will provide. I'm noting
it as an open thread rather than pretending the doll is fully opened.

## Where this leaves us

What I can say with evidence:

- The sample is a modern **XorDDoS** deployment: the decade-old family,
  rebuilt around a fresh Go platform. Old family, new engine.
- The Go platform fetches encrypted configuration from dead drops on
  legitimate services, and its updater can deliver arbitrary modules.
- The operation is professionally run: infrastructure staged a month
  ahead, multiple builds served from the same URL, a dedicated
  config-encryption tool, a current-year Go toolchain. Whether the newer
  build was compiled *after* my honeypot was hit is unprovable from the
  files alone — I flagged it as a hypothesis, not a fact.
- The operators are, with high likelihood, Chinese-speaking: the kill
  list targets Alibaba and Tencent cloud agents, the embedded DNS list
  includes China's 114.114.114.114, and Talos reached the same
  conclusion about the family's controller infrastructure independently.

What remains open, honestly labeled:

- The native host body (only ~4 KB recovered) and the main native
  payload, still inside the matryoshka
- Live config decryption, waiting for the operator to light up a dead
  drop (I'm building a monitor that will tell me the day the "Hello
  World" changes)
- Verification of the recovered password candidate against real ciphertext
- The i386 and aarch64 build variants, collected but not yet analyzed
- The reading side of the shared-memory bridge

## Detections you can use today

Everything above converts into concrete detections:

- **Cron**: any `gcc.sh` entry in `/etc/crontab` or `/etc/cron.hourly/`
- **Files**: `/lib/libudev.so` (the real libudev doesn't live there);
  ten-random-letter binaries in `/usr/bin`
- **Strings**: `BB2FA36AAA9541F0`, `xor64:`, `TEXTENC_BEGIN`, `RTSRC02`
- **Shared memory**: System V segments keyed `RTDN`/`RTDS` (0x5254444e /
  0x52544453)
- **Network**: servers beaconing to workers.dev, GitHub Gist or JSONBin
  with no developer reason to do so

## The real lessons

**When the tools fail, build the tool.** Two standard unpackers refused.
A hundred and fifty lines of Python and an emulation engine did the job.
The barrier to writing your own tooling is lower than the barrier to
waiting for someone else to fix theirs.

**Behavior is not attribution.** The most convincing part of my wrong
answer was how well the story fit. Tidy stories are how analysts get
fooled, by malware authors and by themselves.

**Review is not optional.** A second pair of eyes, human or otherwise,
caught a wrong family name, a wrong register, and a wrong claim about my
own dump. Every correction made the work stronger, and none of them would
have happened in a vacuum.

**Publish the mistakes.** The correction section of this article is the
part I'd want to read if someone else wrote it. Analysts who show their
wrong turns are more trustworthy than analysts who pretend they never
take any.

---

*The catch is in [case 06](https://github.com/227x0/soc-practice/tree/master/cases/06-honeypot-weak-password).
The evidence package with samples lives there too, password-protected.
The emulator source and the recovered function table are in this case folder.
The payload server already serves a build different from the one my honeypot got.
The campaign is alive. I'm still watching.*
