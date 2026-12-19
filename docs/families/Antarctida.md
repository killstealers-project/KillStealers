# Antarctida Stealer — family reference

Antarctida Stealer v1.0.1 is a Russian-market .NET Framework (x86 C#)
Telegram-exfiltration stealer *builder kit*: a WinForms builder
(`AntarctidaBuilder.exe`) plus an unbuilt stub (`AntarctidaStub.exe`) whose
`#US` heap still carries all 27 `%Token%` configuration placeholders — the
builder performs literal UTF-16LE placeholder substitution and emits
`Antarctida_<random>.exe`. Module set spans browsers, crypto wallets, gaming,
messengers, mail, netstat/process-dump, screenshots, wifi, FTP/VPN, webcam,
with melt/startup/watchdog/anti-debug/anti-VM toggles. The kit ships with a
SIGTHEIF signature-cloning utility and pre-made `.sig` files — a builder
package, not a victim build. Config is **not encrypted** anywhere. The
KillStealers extractor walks the `#US` heap and reports either the intact
placeholder set (unbuilt stub) or the substituted values (built sample:
bottoken/chatid → IOCs).

## 1. Family overview

* **Name / version:** Antarctida Stealer v1.0.1.
* **Lineage:** Russian-market .NET kit; related to the CStealer/
  Stealerv37-era .NET stealers only by genre — **no shared constants**
  (FP checks vs 12 families clean).
* **Language / runtime:** C# / .NET Framework, x86 PE (machine 0x14c),
  3 sections, **no packer** (plain .NET metadata: `#~`, `#Strings`, `#US`,
  `#GUID`, `#Blob`).
* **Exfil:** Telegram (bot token + chat id from config).
* **Actor hints:** sold as a builder package with SIGTHEIF utility
  (signature stealing) and sig files (`TOTALCMD64.EXE_sig`, `Exodus.exe_sig`,
  …). No author branding strings beyond the family name.
* **Components:** builder + stub; no panel. No victim builds in corpus —
  the stub is shipped *unbuilt* (placeholders intact).

Components (corpus roots `work/x/antarctida/antarctida-1-0-1-7z/Antarctida
1.0.1/` and `work/x/source-codes/antarctidastubsource-7z/`):

| Role | Path | Size | sha256 |
|---|---|---|---|
| Builder PE (.NET WinForms) | `AntarctidaBuilder.exe` | 3 955 200 | `509491c910da36d079d0833ad8a809722560c1495706af56b7f519d56ccafc48` |
| Stub PE (.NET, unbuilt, placeholders intact) | `Stub/AntarctidaStub.exe` | 184 320 | `66739438d8ccdc97eaf1148504d708a4d5105c926b40f894cd98c071797e2d3e` |
| Sig-theif utility (native) | `Utility/SIGTHEIF/sigthief.exe` | 6 693 935 | `c85e5240da0e9d06677278f01c55f7d2611641ebeeafff9529e383e6948fd9ee` |
| Full stub source (C#) | `AntarctidaStubSource/` | 115 files | — |

The shipped stub's `#US` heap contains all placeholders at offsets
`0xed0`–`0x10b6` (verified: `%BotToken%` @ `0xed0`, `%ChatID%` @ `0xee6`,
`%Mutex%` @ `0xef8`, … `%VPN%` @ `0x10b6`).

## 2. Kit provenance

Ultimate-Stealer-Collection batch material: a 7z kit
(`antarctida-1-0-1-7z`) with builder + stub + SIGTHEIF utility + `.sig`
files, plus a second drop with the **full decompiled C# stub source**
(`antarctidastubsource-7z`, 115 files with IL comments — leaked source;
the stub's `#Strings` carries the decompiler namespace `Stealer1.Stealer.
Steal.Decrypt`). `dnlib.xml` ships next to the builder, suggesting dnlib
use. No kit-authored YARA/writeup/extractor existed — all deliverables
re-derived by fresh static analysis (ECMA-335 walks of both PEs, source
reading, executed crypto round-trips in `verify_antarctida.py`).
TLP:AMBER per the suite header.

## 3. Technical analysis

### Config storage — 27 `#US` placeholders, plaintext

* **Location:** .NET `#US` (user-string) heap of the stub; static class
  `AntarctidaStub.Config` (`AntarctidaStub/Config.cs`) holds one public
  static string per feature, initialized to a placeholder literal.
* **Format:** 27 UTF-16LE placeholder strings, plain text, no encryption, no
  serialization — the builder does literal string substitution.
* **Fields** (order as in the shipped stub `#US`; source `Config.cs` lists
  20 — the 1.0.1 stub adds 7 newer fields, marked `*`):
  `bottoken, chatid, mutex, browsers, crypto, gaming, messangers, mail*,
  netstat*, processdump*, sockets, sysinfo, screenshot, wifi, grabber,
  hide, hosts*, productkey*, melt, startup, watchdog*, antidebug*, antivm*,
  webcam, ftp, vpn`.
* Values: `true`/`false` strings for feature flags; free text for
  bottoken/chatid/mutex. Mutex used as `Global\<mutex>`
  (`AntarctidaStub.Install/Mutex.cs`).

### Builder ↔ stub coupling

The builder reads `Stub/AntarctidaStub.exe` from disk (builder `#US`
contains `AntarctidaStub.exe` and a `Stub not found` error), replaces the
27 placeholder literals with UTF-16LE operator values, and writes
`Antarctida_<random>.exe` (output-name prefix `Antarctida_` at builder `#US`
offset `0x2db`). The builder `#US` contains the identical placeholder set
(offsets `0x2f`–`0x21b`). **No embedded copy of the stub exists inside the
builder** (only one BSJB metadata root present). The exact replacement
mechanics (raw UTF-16 overwrite vs dnlib re-emit) were not disassembled at
IL level; extraction does not depend on it — post-build values live in
`#US` either way.

### Crypto (victim-data side; config never encrypted)

1. **Chromium v10/v11 blobs** (`Chromium.cs` `DecryptValue`, lines 661-678):
   AES-256-GCM, layout `v10|nonce(12)|ct|tag(16)`; key = DPAPI-unwrapped
   Local State `encrypted_key` (32 bytes). Old DPAPI blobs handled when
   `data[0:3]==01 00 00`. Verified round-trip in `verify_antarctida.py`
   (decrypts to `b'https://login.example.com'`).
2. **Gecko** (`Gecko.cs` 463-474): key =
   PBKDF2-HMAC-SHA256(masterPassword‖globalSalt, 1000 iters, 32 bytes),
   AES-GCM, IV = zero-16, tag = last 16 bytes.
3. **Dead-code ChaCha20-Poly1305** class
   (`Stealer1.Stealer.Steal.Decrypt/ChaCha20.cs`) with a **hardcoded key**,
   present in the shipped stub `#US` at offset `0xe6c`:
   base64 `6Y831/Th+kM9GTBNwiWAQgkOLR1+6nZw1B9zjQhylmA=` → hex
   `e98f37d7f4e1fa433d19304dc2258042090e2d1d7eea7670d41f738d08729660`
   (decoded from real stub bytes). The class is unreferenced (dead code) —
   the literal is kept as a strong family anchor; its tag-before-ct layout
   semantics were not reconciled with the BC AEAD convention.

### Notable behaviors

Module breadth (from placeholders): netstat + process dump + sockets,
`hide`, `hosts` and `productkey` grabs, `melt` self-delete, `startup`
persistence, `watchdog`, `antidebug`/`antivm`, webcam screenshot, temp
staging dir `antarctida_pack_` (the zip of stolen data). Stolen-data zip is
password-unspecified in kit material (no archive password constant found);
report decor uses snowflake emoji headers (e.g. `❄ Netstat ❄`).

## 4. YARA suite — `rules/antarctida_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER), both PE-guarded:

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `Antarctida_Suite` | 3 | `$a1 "AntarctidaStub"` (ascii), `$a2 "antarctida_pack_"` (wide) | either |
| `Antarctida_Suite_Support` | 1 | `6Y831/Th+…mA=` (wide, dead-code ChaCha key), `Stealer1.Stealer.Steal.Decrypt`, `%ProcessDump%` (wide), `❄ Netstat ❄` (wide) | 2 of 4 |

Anchor table (from `work/analysis/antarctida/anchors.json`):

| Anchor | Context | Weight | Notes |
|---|---|---|---|
| `AntarctidaStub` | `#Strings` namespace token (17 namespaces) + `#US` + builder resources; ascii and utf16 forms | 3 | unique, FP-clean |
| `antarctida_pack_` | `#US` 0x110c — temp dir prefix for stolen-data zip | 3 | unique |
| `6Y831/Th+kM9GTBNwiWAQgkOLR1+6nZw1B9zjQhylmA=` | `#US` 0xe6c dead-code ChaCha20 key | 2 | single known usage |
| `Stealer1.Stealer.Steal.Decrypt` | `#Strings` 0x3e00 leftover decompiler namespace | 2 | unique |
| `%ProcessDump%` (with `%Netstat%`, `%WebCam%`, `%Watchdog%`) | `#US` placeholder set | 1 | ≥2 must co-present |
| `❄ Netstat ❄` | `#US` 0x15a2 report header | 1 | snowflake decor common in RU stealers; exact string FP-clean |

**Lineage notes:** all FP spot-checks ran against 12 other family corpora
(redline, mars, azorult, pony, lunar, knight, itroublvetsc, phantom, raven,
sircookie, zerotrace, octalyn) — **no hits**. There is no antarctida entry
in `work/demotion_log.json` (no anchors needed demotion), and the v0.3 FP
matrix records the suite firing only on the family's own
`AntarctidaStub.exe` (both rules) — zero cross-family fires in either
direction. The placeholder decor anchors were deliberately parked in the
weight-1 support rule because `%…%` placeholder conventions and snowflake
report decor are genre-wide in RU stealers, even though these exact strings
measured clean.

## 5. Extractor — `toolsrc/antarctidaextractor`

KillStealers extractor contract: `argv[1]` = sample path; `[Antarctida]`
progress lines; `Antarctida_extractor_output.json` in the CWD announced via
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when
`identified:false`), non-zero only for operational failures.

Identification gates (in order): PE magic (`MZ`) → CLI metadata present →
`#Strings` heap contains `AntarctidaStub` / `Antarctida` substring → only
then `identified: true`. Extraction:

* Walks the `#US` heap in **both serializations** (the csc flag-byte layout
  and the dnlib-processed no-flag layout — `DualWalkUS`), because built
  samples re-emitted through dnlib drop the trailing flag byte.
* Strings matching `^%[A-Za-z0-9_]+%$` → placeholders ⇒ **variant
  `unbuilt_stub`**, field names = `s.Trim('%').lower()`; config notes
  explain the builder replacement model.
* Telegram bot tokens / chat ids / Discord webhooks / HTTP URLs found in
  the heap → **variant `built_sample`**; bottoken/chatid land in config
  fields and the IOC set.

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[] (stub unbuilt
template), config{fields, placeholder_fields}, iocs{}, notes`. Static
parsing only; never executed; no network; no writes outside the CWD JSON.

## 6. IOCs

**None recovered.** The kit ships an unbuilt stub (placeholders, no live
token/webhook) and no victim builds exist in the corpus. Static kit
artifacts useful for triage rather than blocking:

| Artifact | Kind | Source |
|---|---|---|
| `Antarctida_<random>.exe` | builder output-name prefix | builder `#US` `0x2db` |
| `antarctida_pack_` | runtime staging dir prefix | stub `#US` `0x110c` |
| `Global\<mutex>` | mutex namespace | `AntarctidaStub.Install/Mutex.cs` |
| `6Y831/Th+…mA=` ChaCha key | dead-code constant (hex `e98f37d7…08729660`) | stub `#US` `0xe6c` |
| `.sig` files (TOTALCMD64.EXE_sig, Exodus.exe_sig, …) | SIGTHEIF signature clones | kit `Utility/` |

Per-build operator-controlled values (do not block-list blanks): bottoken,
chatid, mutex.

## 7. Validation record

**Validation record pending** — no `work/validations/antarctida.json`
exists at the time of this writing, so no target/result/negative-control
data are recorded here; nothing is invented in its place. The YARA suite
itself is compile-clean per its header (anchors byte-verified against the
family corpus; FP cross-checked against the v0.3 FP matrix, which shows
`Antarctida_Suite` + `Antarctida_Suite_Support` firing on the shipped
unbuilt stub and nothing else).

## 8. Limitations & known gaps

1. **No built victim sample exists** — the `built_sample` branch of the
   extractor (values in the placeholder slots) is derived from the builder's
   documented replacement model, not exercised against a real operator
   build; the unbuilt-stub branch is verified against the shipped bytes.
2. **Builder replacement mechanics not IL-disassembled** (raw UTF-16
   overwrite vs dnlib re-emit). The `DualWalkUS` both-serializations walk
   covers both outcomes, but a third serialization style would need a new
   branch.
3. **ChaCha20 dead-code semantics unreconciled** (tag-before-ct order vs
   BouncyCastle AEAD convention) — class unreferenced; treated as an anchor
   only, never as a decryption path.
4. **Version drift:** the shipped 1.0.1 stub has 7 fields the leaked source
   `Config.cs` does not (mail, netstat, processdump, hosts, productkey,
   watchdog, antidebug/antivm set) — other Antarctida versions may differ
   again; the placeholder-regex approach is version-tolerant but the field
   *name* list is not pinned.
5. IOCs are empty by construction (unbuilt kit); any campaign attribution
   must come from built samples, none of which are in the corpus.
