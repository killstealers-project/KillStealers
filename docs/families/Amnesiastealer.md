# AmnesiaStealer — family reference

AmnesiaStealer is a Python 3.10 **builder kit** (customtkinter GUI) and
**Blank-Grabber derivative**: it reuses the Blank-c lineage machinery — the
`PyInstallem:` / `bye-runtime-tmpdir` PyInstaller metadata patch and the
Blank-c Discord injection JS — wrapped in its own obfuscation stack (AmnesiaX
marshal/rot13/lzma layers) and delivery chain (AES-256-GCM container
`amnesia.aes` inside a PyInstaller onefile `based.exe`, masquerading as
RuntimeBroker, inside a header-encrypted RAR SFX). Exfiltration is a Discord
webhook or Telegram (`token$chat_id`), with large-log overflow to
gofile.io/anonfiles. Author branding is "Amnesia333"; update server
`amnesiavxcz.com`; Telegram channel `t.me/Shadunabus`. The KillStealers
extractor unwraps the whole chain statically — SFX → CArchive → GCM container
→ inner zip → `stub-o.pyc` marshal consts → C2 endpoint, mutex and archive
password — without executing anything.

## 1. Family overview

* **Name / version:** Amnesia Stealer (builder title "Amnesia Builder").
* **Author:** "Amnesia333" (`gui.py:123` — contact for version complaints);
  channel `https://t.me/Shadunabus` (dist placeholder).
* **Language / runtime:** Python 3.10.11 (READme pin); customtkinter builder
  GUI; PyInstaller 5.1 onefile stub; UPX not used; final wrapper is RAR SFX
  (WinRAR 6.24 toolchain shipped, **with a leaked `rarreg.key`**).
* **Lineage:** Blank-Grabber derivative — shares the PyInstaller metadata
  patch and structure with blank-grabber, kayzo, tornado, viro, rose corpora
  (FP scan §4), and injects the Blank-c Discord injection JS.
* **Obfuscation chain:** AmnesiaX (marshal → base64 → 4-way rot13/reverse
  split → exec, then lzma layers) + AES-GCM container + PyInstaller onefile +
  sigthief cert cloning + RAR SFX.
* **C2:** Discord webhook OR Telegram (`token$chat_id`); big-log overflow
  upload to gofile.io / anonfiles.com.
* **Components:** builder + stub; **no panel**. No prebuilt victim binary in
  the corpus — the kit is build-time only.

Components (corpus root `work/x/source-codes/amnesiastealer-7z/AmnesiaStealer/
AmnesiaStealer/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Builder GUI | `gui.py` | ~36 KB | `156d91e994004fbe639c00cc4d88a980120580201a224927f24274131bd7afe5` |
| Stub source | `Amnesiadb/stub.py` | 1 875 lines | `204236243c0a0e565c19f0efed71e4cb012fc3e5027bdd708d50f0fb2c290996` |
| Config injector | `Amnesiadb/process.py` | 204 B×4 | `19cdd336591f79fa5b391a3995e11c2d5538999c368c952c716d3ec77a734bcf` |
| Runtime loader | `Amnesiadb/loader.py` | 23 lines | `af1d423638172fb5f977dd91c9de0f802aa5ce6a57b3df635034e9be326096d7` |
| Obfuscator | `Amnesiadb/AmnesiaX.py` | 138 lines | `68cb5ff9bca226e4fae5a45c84d770c7bf678eec4d71b0cb2919c82ecd6b645a` |
| Embed tool | `Amnesiadb/extractor.py` | 391 lines | `c8e6e4259da486553559e9e88f844634ee872f4f5288f5920e557bf71fb2f535` |
| Build pipeline | `Amnesiadb/run.bat` | 54 lines | `700518f0179ca25ce879cf0aaf486a132b772c5d9fed2069f8766542821fb6ff` |
| Builder bootstrap | `Builder.bat`, `config.json`, `READme.txt` | 2.2 KB | manifest |
| SFX script | `variables/Scripts/dist/xfs.conf` | 97 B | `91634ee58f7cae0988a5402d5240778177fb8b46c0dba41148e2872a437780f8` |
| WinRAR toolchain + leaked key | `variables/Scripts/dist/*` (Rar.exe, Default.SFX, `rarreg.key`) | ~8.5 MB | `rarreg.key` `00600a58079ffce6452ed84bb4fc7535c0fb65c8801203349af6e94d6735f48f` |
| TG ad placeholder | `variables/Scripts/dist/main.py` | 34 B | `4ec04cea…` |
| Update hash | `Custom/hash` (`{"hash": "cd68ead8d58c2eb2b5e9ece373138f02"}`) | — | `4a065aec…` |

## 2. Kit provenance

Material arrived in the Ultimate-Stealer-Collection batch as a 7z source drop
(`amnesiastealer-7z/AmnesiaStealer/`, builder + full stub source +
obfuscator + WinRAR toolchain with a pirated license key). Upstream credit
inside the kit: **Blank-Grabber (Blank-c)** — the Discord injection JS is
fetched verbatim from `raw.githubusercontent.com/Blank-c/Discord-Injection-BG`
and the postprocess metadata patch is the Blank lineage patch. Author
distribution channel: `t.me/Shadunabus`; update/hash server
`amnesiavxcz.com`. READme notes the Python 3.10.11 pin and "Pass from logs
is amnesia". No kit-authored YARA/writeup/extractor existed; all deliverables
were re-derived by fresh static analysis, with every crypto chain verified
by executed Python round-trips on real kit bytes
(`work/analysis/_w2a/verify_amnesia.py`). TLP:AMBER per the suite header.

## 3. Technical analysis

### Final victim file layout (run.bat:32-42)

```
main.exe / Build.exe (outer PyInstaller or raw SFX)
└── Build.exe = RAR SFX (password "beznogym", script xfs.conf: extract to
      C:\ProgramData\Microsoft, Setup=hacn.exe, Setup=based.exe, Silent=1,
      Overwrite=2, Update=U)
     └── based.exe (PyInstaller onefile; entry renamed from loader-o to random;
          version = Runtime Broker 10.0.19041.746)
          ├── amnesia.aes  = reverse(zlib(AES-256-GCM(key32,iv12)(zip(stub-o.pyc))))
          ├── loader (inlined key/iv as base64 literals) → zipimporter("stub-o")
          ├── rar.exe + rarreg.key (log archiver)
          └── optional bound.amnesia = reverse(zlib(bound exe))
```

### Config storage — JSON → placeholder injection → base64 literals

The GUI builds a settings JSON (`gui.py:457-492`) injected into the stub by
plain string-placeholder replacement (`process.py:22-61`):

```
settings: c2[mode,str], mutex(random16), pingme, vmprotect, startup, melt,
          uacBypass, archivePassword("amnesia"), consoleMode, debug,
          pumpedStubSize, boundFileRunOnStartup
modules:  captureWebcam/Passwords/Cookies/History/Autofills/DiscordTokens/
          Games/WifiPasswords/SystemInfo/Screenshot/TelegramSession/
          CommonFiles/Wallets, fakeError[bool,(title,msg,icon)],
          blockAvSites, discordInjection
```

Sensitive values land as base64 literals in the stub source:
`C2 = (0, base64.b64decode("<webhook>").decode())`, `Mutex =
base64.b64decode("…")`, `ArchivePassword = base64.b64decode("…")`
(`process.py:24-26,106-108`); `%injectionbase64encoded%` ← base64 of the
Blank-c injection JS with the webhook re-embedded as
`%WEBHOOKHEREBASE64ENCODED%` (`stub.py:906`).

### Crypto chains (all verified by executed round-trips, `verify_amnesia.py`)

1. **Stub container** (`process.py:176-189`, `loader.py:5-22`): key =
   `os.urandom(32)`, iv = `os.urandom(12)` — **random per build**, embedded as
   base64 literals in the loader; `pyaes.AESModeOfOperationGCM(key, iv)` —
   AES-256-GCM with **no tag on decrypt** (pyaes quirk); layering
   `zlib.compress(ct)[::-1]` → `amnesia.aes`; loader:
   `zlib.decompress(blob[::-1])`. Round-trip + config recovery from the
   decrypted pyc: B1–B4 PASSED.
2. **Stub source string obfuscation** (`process.py` `EncryptString`): base64
   literals — statically recoverable.
3. **AmnesiaX layers**: `marshal(compile(code))` → base64 → split into 4
   parts `rot13(p0) | p1 | p2[::-1] | p3` → exec chain; then lzma +
   further layers (`encrypt2/encrypt3`). Layer-1 reassembly verified (C1
   PASSED).
4. **extractor.py embed chain** (bound exe): marker `b'MQAZWERPASDZXW'` /
   reversed end marker; password `'RAMRANCHREALLYROCKS'` → key =
   `sha256(password)`; blob = `[16B IV][AES-GCM PKCS7]` (D1 PASSED —
   decrypts to plaintext).
5. **bound.amnesia** (`process.py:63-71`): `zlib.compress(bound)[::-1]`.
6. **RAR**: SFX `-hpbeznogym` (header-encrypted); log archive
   `rar a -hp"amnesia"` (`stub.py:1594`).
7. Browser creds: Chromium AES-GCM v10/v11 DPAPI+AES (`stub.py` sqlite3 +
   ctypes `CryptUnprotectData`).

### Builder ↔ stub coupling

`process.py` patches the stub source text (placeholders above), compiles to
`stub-o.pyc`, zips, GCM-encrypts with fresh random key/iv, embeds those as
base64 literals into the loader source, then `run.bat` drives PyInstaller
(onefile, RuntimeBroker version resource) and WinRAR SFX assembly.
`postprocess.py:55-65` randomizes the loader entry name in the archive index
and rewrites PyInstaller metadata strings (`PyInstallem:`,
`bye-runtime-tmpdir`).

### Notable behaviors

VM detection via generated probe domain `https://amnesia-<random>.in` +
`http://ip-api.com/line/?fields=hosting` (`stub.py:110`); `vmprotect`,
`uacBypass`, `melt` (self-delete), `startup`, `fakeError`, `blockAvSites`,
`pumpedStubSize` (junk padding); sigthief certificate cloning at build time.

## 4. YARA suite — `rules/amnesiastealer_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER). Note: the identifying rule is
**text-oriented** (no PE guard — it must catch `.py`/`.pyw` sources and
obfuscated outputs, not only PE artifacts):

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `Amnesiastealer_Suite` | 3 | `$a1 "MQAZWERPASDZXW"`, `$a2 "RAMRANCHREALLYROCKS"` | either |
| `Amnesiastealer_Suite_Support` | 1 | `amnesia.aes`, `beznogym`, `amnesiavxcz.com`, `t.me/Shadunabus`, `hacn.conf`, `bound.amnesia`, `PyInstallem:`, `# Amnesia Stealer` | 2 of 8 |

Anchor table (from `work/analysis/amnesiastealer/anchors.json`):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `MQAZWERPASDZXW` | `extractor.py:10` embed marker | 3 | **unique** (0 hits corpus-wide) |
| `RAMRANCHREALLYROCKS` | `extractor.py:11` embed password | 3 | **unique** |
| `amnesia.aes` | GCM container member name | 2 | unique — persists in the CArchive index of built exes |
| `beznogym` | RAR SFX header password, `run.bat:40` | 2 | unique |
| `amnesiavxcz.com` | builder update server, `gui.py:75` | 2 | unique (IOC) |
| `t.me/Shadunabus` | author TG channel | 2 | unique (IOC) |
| `hacn.conf` | SFX stub runtime name, `run.bat:38-39` | 2 | unique |
| `bound.amnesia` | bound-exe container name | 2 | unique |
| `# Amnesia Stealer` | AmnesiaX obfuscated-output comment | 2 | unique |
| `PyInstallem:` | `postprocess.py:11` PyInstaller patch | 1 | **not family-exclusive** — Blank-Grabber lineage marker |
| `bye-runtime-tmpdir` | `postprocess.py:12` | 1 | same lineage — w1 |

**Lineage notes (Blank-Grabber family tree):** `PyInstallem:` /
`bye-runtime-tmpdir` also appear in blank-grabber, kayzo, tornado, viro and
rose corpora; they live only in the weight-1 support rule and are explicitly
forbidden from identifying alone. The v0.3 FP matrix confirms the split both
ways: `Amnesiastealer_Suite` fires on `extractor.py`,
`Amnesiastealer_Suite_Support` on `process.py`/`run.bat` (own corpus only);
conversely the blank-grabber / tornado / viro suites fire on Amnesia's
`postprocess.py` (the shared lineage marker file) — recorded in
`work/fp_matrix.json` as expected cross-lineage hits, not FPs. No amnesia
anchors appear in `work/demotion_log.json`; the two lineage strings were
down-weighted at design time per the anchor table.

## 5. Extractor — `toolsrc/amnesiastealerextractor`

KillStealers extractor contract: `argv[1]` = sample path;
`[AmnesiaStealer]` progress lines; `AmnesiaStealer_extractor_output.json` in
the CWD announced via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to
completion (even when `identified:false`), non-zero only for operational
failures.

Identification gates: unique text anchors (`MQAZWERPASDZXW`,
`RAMRANCHREALLYROCKS`, `amnesia.aes`, `beznogym`, `amnesiavxcz.com`,
`t.me/Shadunabus`, `hacn.conf`, `bound.amnesia`, `# Amnesia Stealer`) — the
Blank-lineage `PyInstallem:` / `bye-runtime-tmpdir` markers are **never**
sufficient. Two input classes:

1. **Source-form kit files** (.py/.bat/.txt): anchor-based identification;
   `gui.py` yields the `amnesiavxcz.com` IOC.
2. **Built victim artifact** (SFX / based.exe / extracted pieces):
   * RAR SFX → open with password `beznogym` → `based.exe` (+ `hacn.exe`).
   * PyInstaller CArchive walk (magic `MEI\x0c\x0b\x0a\x0b\x0e`), member
     `amnesia.aes` + loader pyc (entry name randomized — located
     behaviorally: the member whose bytecode references `amnesia.aes` /
     `sys._MEIPASS` and whose consts contain `base64.b64decode(`).
   * Loader consts → base64 key/iv (32 B/12 B).
   * `ct = zlib.decompress(amnesia.aes[::-1])` → AES-256-GCM decrypt
     (no-tag pyaes semantics) → inner zip → `stub-o.pyc` (Python 3.10
     marshal) → **marshal const scan without exec**: C2 tuple
     (mode, b64str) → webhook URL or `token$chat_id`; mutex;
     ArchivePassword.

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[], config{fields
incl. c2_mode, c2_endpoint, mutex, archivePassword}, iocs{gates/…},
artifacts[], notes`. Log archives use RAR password `amnesia` (documented in
the output notes for responders). Static parsing only; no execution; no
network; no writes outside the CWD JSON.

## 6. IOCs

| IOC | Kind | Source |
|---|---|---|
| `https://amnesiavxcz.com` | update/hash server (author infra) | `gui.py:75` |
| `cd68ead8d58c2eb2b5e9ece373138f02` | update-check hash value | `Custom/hash` |
| `https://t.me/Shadunabus` | author Telegram channel | `dist/main.py:1` |
| `https://raw.githubusercontent.com/Blank-c/Discord-Injection-BG/refs/heads/main/injection-obfuscated.js` | injection source (upstream) | `process.py:20` |
| WinRAR `rarreg.key` sha256 `00600a58079ffce6452ed84bb4fc7535c0fb65c8801203349af6e94d6735f48f` | leaked license key shipped in kit | `variables/Scripts/dist/rarreg.key` |
| RuntimeBroker.exe / Microsoft Corporation / 10.0.19041.746 | version masquerade | `Amnesiadb/version.txt` |
| `https://amnesia-<random>.in`, `http://ip-api.com/line/?fields=hosting` | VM-detection probes | `stub.py:110` |
| `api.gofile.io` / `api.anonfiles.com` | overflow file hosts | stub source |
| RAR passwords `beznogym` (SFX) / `amnesia` (logs) | kit constants | `run.bat:40`, `stub.py:1594` |
| `amnesia.aes`, `bound.amnesia`, `hacn.conf`/`hacn.exe` | build artifacts | `run.bat`, `process.py` |

No live victim webhook exists in the corpus (kit unconfigured — c2 empty in
`config.json`). C2 endpoint per build is operator-controlled.

## 7. Validation record

From `work/validations/amnesiastealer.json` (target `gui.py`, the builder
artifact — the corpus is source-only):

* **Result:** exit 0, `identified: true`; IOC gate `https://amnesiavxcz.com`
  (builder update server); the other builder sources (`loader.py`,
  `process.py`, `AmnesiaX.py`, `extractor.py`, `run.bat`, `stub.py`) also
  identify via the unique anchors.
* **Built-artifact vector** (synthetic, per the analysis + fixture): a
  synthetic PyInstaller onefile `based.exe` with an `amnesia.aes` container →
  CArchive walk → loader b64 key/iv → reverse+zlib+AES-256-GCM(no-tag) →
  zip → `stub-o.pyc` consts → `c2_mode`, `c2_endpoint`, `mutex`,
  `archivePassword` recovered in **both** Discord and Telegram modes.
* **Negative controls:** WhiteSnake `dumper.exe` (a foreign PyInstaller
  binary) and blank-grabber `postprocess.py` (lineage-only
  `PyInstallem:`/`bye` markers) correctly **not** identified, exit 0.
* `go build` + `go vet` clean; the four analysis crypto chains
  (`verify_amnesia.py`) back the extractor's constants (B1–B4, C1, D1 all
  PASSED).

## 8. Limitations & known gaps

1. **No shipped victim build in corpus** — steps 1-2 of the extraction chain
   (SFX unwrap, CArchive walk) are design-verified against the kit sources
   and a synthetic fixture, not exercised against a real operator build.
2. **Randomized loader entry name** (`postprocess.py:55-65`) means the loader
   pyc is located behaviorally (reads `amnesia.aes` from `_MEIPASS`), not by
   fixed name — a heavily reshaped build could break that heuristic.
3. **`extractor.py` embed chain appears unused by the build pipeline** —
   `gui.py` imports `extract_file` but never calls it; its constants are
   assumed to serve operator/other-kit reuse. Still the strongest anchors.
4. **Python 3.10.11 marshal pin:** const extraction was verified with a 3.12
   `compile` (format-compatible); a real build emits 3.10 magic
   (`a7 0d 0d 0a`) — expected compatible, flagged as an assumption.
5. SFX-embedded `rar.exe` + `rarreg.key` and sigthief cert cloning make
   per-build artifacts (certs, SFX layout) variable — the extractor keys on
   container/password constants, which are stable.
