# Investigation notes (working log, v1-v5)

Raw chronological notes from the analysis. Claims are labeled:
**[log]** seen in honeypot telemetry, **[bin]** seen in the binary/dump,
**[hypothesis]** not yet proven.

## v1: extraction

- Sample `vynhnctmmd`: ELF32 i386, static, UPX 5.0 with stripped section
  table. `upx -d` (4.2.4 and 5.0.1) refuses: "not packed by UPX". **[bin]**
- unipacker: PE-only, no ELF support.
- Custom Unicorn emulator (x86-32): segment mapping from phdrs, fake
  process stack (argc/argv/envp/auxv), Python-implemented syscalls.
- First run died at 391 instructions: no auxv. Fixed with a proper stack.
- Syscall trace revealed the memfd scheme: `memfd_create` (i386 syscall
  356) -> write -> mmap -> jump. **[bin]**
- 73,269,974 instructions to the first memory snapshot, 6.5 MB image.
- Strings through the packer earlier: Go runtime fragments, UPX 5.0
  memfd stub, `POST / HTTP/1.`, partial `https://twilig...` **[bin]**

## v2: structure and identification

- GoReSym fails: "no valid pclntab" (Go 1.26 too new). Hand-written
  pclntab parser (go1.20+ format): **6,859 functions, 744 files**. **[bin]**
- Go version string: `go1.26.1`. **[bin]**
- Module: `example.com/read-remote-text`. Internal packages:
  - `sourceconfig` (Read, URLs): dead-drop config fetcher
  - `textcrypto` (Decrypt, ExtractCiphertext, extractTaggedValue, newAEAD)
  - `updater` (Manifest.EnabledPrograms, Program.Select/Command/
    validateExecution, Install, validateELF, validateDownload,
    verifyCachedProgram, IsNewer, parseVersion): modular program platform
  - `dnsshm` (EncodePlaintext, Validate, writeDomainAt)
- main.*: acquireUpdateLock, restart, runApplication,
  runningExecutableChanged, startBackground. Self-update with SHA-256
  verification ("SHA-256 verification failed for the new executable;
  keeping the old executable"). CLI flags: --version, --check-update,
  --foreground. **[bin]**
- Config marker: `RTSRC02_BEGIN___` followed by 4 URLs. **[bin]**
- Dead-drop URLs (defanged):
  - `hxxps://twilight-mountain-dacb.goto2022[.]workers[.]dev/`
  - `hxxps://gist.githubusercontent[.]com/moldave/60647718ef8e046697f949ac1c0d7e62/raw/8187fb5b7e5f5ef7f97a8a8be99ae2bbe576b779/config.txt`
  - `hxxps://api.jsonbin[.]io/v3/b/6ac53911ac6210605a1a02e1`
  - `hxxp://0xdeadbeefcafebabe[.]com/config.txt`
- Payload server `195.20.19[.]69` (Apache/2.4.58 Ubuntu, root 403):
  `new.php?type=` returns builds for x86_64/i386/arm/mips/arm64, but arm
  and mips return x86-32 binaries. Real builds: two x86-32 versions +
  one aarch64. **[bin]**
- Honeypot's `vynhnctmmd` (03b8fa3c...) differs from the current server
  build (4b731cca... = the dropped `libudev.so`). Two different builds
  from one URL mean active maintenance; **when** each build was compiled
  cannot be proven from the files alone, so "rebuilt within ~24 h of the
  infection" is **[hypothesis]**, not **[bin]**.
- Full cron string: `sed -i '/\/etc\/cron.hourly\/gcc.sh/d' /etc/crontab
  && echo '*/3 * * * * root /etc/cron.hourly/gcc.sh' >> /etc/crontab` , 
  idempotent self-persistence every 3 minutes. **[bin]+[log]**

## v3: OSINT

- GitHub user `moldave`: created 2026-10-06 18:19:47 UTC, profile updated
  +29 s, config gist pushed +2 min, zero other activity. Throwaway. **[log]**
- `0xdeadbeefcafebabe.com` registered 2026-10-30, 1 year. **[log]**
- urlscan.io: zero scans for both domains (no public scanner exposure).
- github.com/moldave.keys: empty.
- Dead-drop bodies at check time (2026-11-29): exactly "Hello World" /
  "Hello World!", no tagged ciphertext present. Whether real config is
  served selectively (IP/UA) is unknown. **[log]**
- All C2/dead-drop fetches were done read-only from the lab.

## v4: attribution correction

Initial call: Kinsing/H2Miner (behavioral: cloud-agent kill list, rival
eviction, wget/curl renaming). **Wrong.**

Peer review flagged XorDDoS. Hard markers, all confirmed against public
reporting:

| Marker | Source |
|---|---|
| XOR key `BB2FA36AAA9541F0`, 58 copies in the unpacked image | Cisco Talos Apr 2025: "latest version of XorDDoS continues to use the same XOR key" |
| `/etc/cron.hourly/gcc.sh` every 3 min | Documented XorDDoS persistence since 2014 |
| `/lib/libudev.so` drop path | Trend Micro family description |
| 10-random-letter naming | Documented XorDDoS convention |
| Defender verdict on the packed sample: `Trojan:Linux/Xorddos.A` | Microsoft (initially dismissed by me; my mistake) |
| Chinese-speaking operators | Talos controller analysis; consistent with 114.114.114.114 in config and the Alibaba/Tencent kill list |

Two-ELF structure verified in the dump: outer ELF at offset 0 (entry
0x628f70), inner Go ELF at 0x10b0 (entry 0x80db680, base 0x8048000).
`gcc.sh` string at 0x94a (outer). `RTSRC02` at 0x5da210 (inner). The
mystery LEA constants 0x83xxxxx resolve as inner-binary rodata
(0x83e62a1 - 0x8048000 = 0x39e2a1). **[bin]**

Carved inner ELF: `go_loader.elf`, 6,371,264 bytes, sha256
`630d382e7e3d443a7326ba6e92ef4584f7c05dd9c3c5fb4e4600b14803873197`,
loads in Ghidra via phdrs.

## v5: crypto (reversed by the reviewer, context confirmed)

- Tags `[TEXTENC_BEGIN]`/`[TEXTENC_END]`, prefix `textenc:v1:`, Base64
- Block: 16-byte salt + AES-GCM (12-byte nonce, ciphertext, 16-byte tag)
- KDF: PBKDF2-SHA256, 600,000 iterations, 32-byte key
- Password candidate recovered from the binary (44 chars). **Withheld**
  pending disclosure decisions; **unverified** (no live ciphertext
  available to test it against). Scheme mapped != crypto solved.
- Embedded error string: "Invalid ciphertext format: expected
  textenc:v1:; generate the TXT content with the encryption program
  first": the operator has a dedicated config-encryption tool. **[bin]**
- dnsshm resolved: System V shared memory, keys 0x5254444e (RTDN) and
  0x52544453 (RTDS), 4096 bytes, mode 0600, values
  `"xor64:" + base64(value XOR BB2FA36AAA9541F0)`. The Go side encodes
  values with the XorDDoS key; the reading side (native) not yet located. **[bin]**

## v5b: emulator errata and the file-image resolution

- Reviewer-found bug: i386 mmap2 passes fd in EDI, my code read EDX
  (prot). Fixed. Re-run produced an identical image because the stub uses
  old_mmap (90) with an args struct, which was parsed correctly all along.
- Reviewer's "A5 filler at 0x628f70" and my "OEP 0x641230": both
  explained by the key insight: **the dump is a file image, not a memory
  layout**. `readelf -l` on it parses perfectly (8 phdrs, code at file
  offset 0x617f70 = vaddr 0x628f70). The memfd content is the unpacked
  binary as a file. The old "OEP" heuristic value is retracted.
- Executable segment of the outer host is mostly unpopulated in the image
  (about 4 KB of real code near 0x629001): the native host body is not
  fully recovered from this run. So the dump is the unpacked **Go engine**
  in full, but only a fragment of the native XorDDoS body.

## v6: instrumented run (full syscall logging)

```
memfd_create -> fd 100
ftruncate(100, 0xf85)
mmap(RW, fd=100) ; write 3,973 bytes ; mmap(RX, MAP_FIXED, fd=100)
close(100)
jump to loader entry (memfd+0xc)
loader: open("/proc/self/exe")   <- string present in loader body
```

- The stub stages a **3,973-byte loader** through a memfd, remaps it
  read-execute and jumps in. **[bin/emulated]**
- The loader re-opens `/proc/self/exe`: it re-reads its own packed file
  to extract the main payload. **[bin/emulated]**
- Emulation currently stops at that open (a Unicorn quirk with int 0x80
  in the remapped region). Supporting virtual `/proc/self/exe` is the
  next iteration.

## Open threads

1. Main native payload extraction (virtual /proc/self/exe in the emulator)
2. Live config decryption (waiting for a dead drop to go live)
3. i386 third build and aarch64 build: collected, not analyzed
4. Native-side reader of RTDN/RTDS shared memory
5. Disclosure path for the config password candidate (CERT first)
