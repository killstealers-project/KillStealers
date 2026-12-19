# Sentinel Stealer (Sentinel Grabber v1.0.1) — family reference

Sentinel Stealer / SentinelGrabber (GitHub `x64assembler/SentinelGrabber`,
mutex credit handle **byt3d4sh**) is a modern C#/.NET credential stealer
whose README credits **Phemedrone for the base and xaitax for the
user-mode app-bound-encryption decryption**. It grabs from 70+ browsers —
Chromium via the **app-bound-encryption COM IElevator elevation trick**:
the kit ships a native `ChromiumDecryptor.dll` that is dropped and
injected into the browser process, with results returned over the named
pipe `\\.\pipe\SentinelPipe` — plus Gecko/NSS, KeePass/WinAuth, wallets,
FTP, mail, messengers (incl. Tox), VPN configs, screenshots and a file
grabber. Exfiltration is Telegram `sendDocument`. The corpus contains
**both** the full C# + native C++ source release *and* the shipped
v1.0.1 kit: a WPF .NET 10 builder (`SentinelStealerBuilder`) plus a
ConfuserEx-protected stub template whose config is two UTF-16 `#US`
placeholders (`%BotToken%` @753872, `%ChatID%` @753894) that the builder
replaces byte-for-byte. The extractor recovers the token/chat-id pair,
the grabber patterns, and identifies all three component types.

## 1. Family overview

* **Name / versions:** "Sentinel Grabber" / "SentinelStealer" — GitHub
  `x64assembler/SentinelGrabber`; shipped kit labelled **1.0.1** plus a
  full source release; mutex string `tuff_stealer_made_by_byt3d4sh`
  credits handle **byt3d4sh**.
* **Lineage:** **Phemedrone-based** (README credits) with **xaitax's
  user-mode app-bound-encryption decryption** bolted in via a native
  COM-elevator payload.
* **Language / components:** .NET C# stub + native C++
  `ChromiumDecryptor.dll`; builder = WPF **.NET 10** (the exe is a plain
  apphost; the `SentinelStealerBuilder.dll` holds the logic).
* **Packer (stub):** ConfuserEx fork — `Confuser.Core 1.6.0+447341964f`
  marker at stub offset 753951.
* **Architecture (Chromium grab):** `ChromiumDecryptor.dll` is dropped
  and **injected into the browser process**, performs the IElevator COM
  elevation (app-bound key `app_bound_encrypted_key`,
  `CryptStringToBinaryA` prefix-skip-4), and returns decrypted results
  over the named pipe `\\.\pipe\SentinelPipe`
  (BrowserInjector.cs:92 `new NamedPipeServerStream("SentinelPipe", …)`).
* **Exfil:** `https://api.telegram.org/bot{BotToken}/sendDocument?chat_id={ChatID}`
  (zip + caption).
* **Mutex:** `StringToHex("tuff_stealer_made_by_byt3d4sh")` → hex ASCII
  `747566665F737465616C65725F6D6164655F62795F6279743364347368`
  (source-verified; hidden by ConfuserEx in the shipped template).
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory:

| file | size | sha256 | role |
|---|---|---|---|
| `sentinel-1-0-1-zip/…/SentinelStealerBuilder.exe` | 162 304 | `4c87588943e9a3ec6f2925aaa16db16fdac5444484373d0e2909c50e6a14a306` | WPF builder apphost (.NET 10) |
| `…/SentinelStealerBuilder.dll` | 18 432 | `b05334f2cf881fcdec0c08b0d643a2891b0ac249096d75718375cc89b5490a87` | builder logic (holds the placeholder pair in its own #US) |
| `…/Stub/SentinelStealer.exe` | 771 072 | `59534d9a7fa86f34e864f5e490ed6ef40a72f4afbedfadf0986d45b2fe09590f` | stub template (ConfuserEx-protected, placeholders) |
| `source-codes/…/Resources/ChromiumDecryptor.dll` | 314 368 | `aa72be4f9c7c00ac6f6ffe6a8d7fcaf29e20a17c353095dc68b9e300ad81feae` | native x64 COM-elevation payload |
| source tree `SentinelStealer` + `ChromiumDecryptor` (~96 files) + `dnlib.dll` (1 182 720) | — | — | full source release |

## 2. Kit provenance

Two corpus drops in the Ultimate-Stealer-Collection batch: the **full
source release** (`source-codes/sentinelstealer-release-7z/`,
"SentinelStealer - Release": ~96 C# / C++ files, README credits
Phemedrone + xaitax) and the **shipped builder+stub kit**
(`sentinel-stealer/sentinel-1-0-1-zip/`, v1.0.1: WPF .NET 10 builder,
ConfuserEx stub template). Authorship is self-documented (repo
`x64assembler/SentinelGrabber`, mutex credit `byt3d4sh`). One notable
builder behavior: it **stores the operator's tokens in a database**
(strings `bot_token / chat_id / hashed_bot_token / hashed_chat_id`,
"Failed to store tokens in database!") — i.e. the builder phones home /
keeps records of every built sample (database location/format not found,
§8). All KillStealers deliverables were re-derived by fresh static
analysis of all components; the config vector was proven by a
replace+extract round-trip on the real template bytes.

## 3. Technical analysis

### Config storage — plain UTF-16 literal replacement (no crypto)

* Source form — `Config/Settings.cs` (Obfuscation-Exclude):
  `FilePatterns = {"*.txt","*seed*","*.dat","*.mafile"}`,
  `GrabberFileSize=5`, `GrabberDepth=2`, **`BotToken="%BotToken%"`**,
  **`ChatID="%ChatID%"`**.
* Stub template (ConfuserEx-protected): the placeholders are UTF-16LE
  `#US` literals — **%BotToken% @753872, %ChatID% @753894**
  (byte-verified). Other template `#US` literals: `*.txt *seed* *.dat
  *.mafile`.
* Builder (WPF): reads the stub file, requires Bot Token + Chat ID
  ("Bot Token and Chat ID are required!"), replaces the placeholders,
  writes the output, and records the tokens in its database.
* Builder↔stub coupling = plain UTF-16 literal replacement (no resource
  or overlay games).

### Credential decryption (victim-side)

Chromium app-bound via **IElevator COM** (`IElevatorChrome` CLSIDs,
e.g. `{708860E0-F641-4611-8895-7D86-7DD3675B}`, IElevator IID
`463ABECF-410D-407F-8AF5-0DF3-5A00-5CC8`); AES-GCM (AesGcm.cs),
ChaCha20Poly1305, DPAPI (DpApi.cs), CNG (Cng.cs); app-bound key via
`CryptStringToBinaryA` with the `"app_bound_encrypted_key"` prefix
skip-4. The stub's own config has **no encryption** (plaintext
placeholders — verified).

### IPC

Native↔managed channel: named pipe `\\.\pipe\SentinelPipe` (wide string
in `ChromiumDecryptor.dll` @267202; stub source BrowserInjector.cs:92).

## 4. YARA suite — `rules/sentinelstealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `SentinelStealer_Suite` | 3 | any of: `SentinelStealer` (#Strings namespace) / `SentinelPipe` (wide, native payload) / `tuff_stealer_made_by_byt3d4sh` (mutex credit) |
| `SentinelStealer_Suite_Support` | 1 | `2 of them`: `%BotToken%` (wide, with `%ChatID%`), `*.mafile` (wide, FilePatterns set), ConfuserEx fork marker |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `SentinelStealer` | #Strings namespace (6 ascii + 4 wide occurrences in stub) | 3 | yes |
| `SentinelPipe` | native ChromiumDecryptor.dll @267202 + BrowserInjector.cs:92 | 3 | yes |
| `tuff_stealer_made_by_byt3d4sh` | mutex string hex-encoded in MutexControl.cs | 3 | yes |
| `*.mafile` (+ `*seed*`, `*.dat`, `*.txt`) | stub `#US` FilePatterns | 2 | yes (as a combo) |
| `%BotToken%` + `%ChatID%` | stub template `#US` @753872/@753894; builder dll `#US` | 1 (support, **demoted**) | **no — generic builder placeholder names, shared with the Antarctida kit's stub template** |
| `Confuser.Core 1.6.0+447341964f` | stub @753951 obfuscator marker | 1 (support) | no — generic ConfuserEx fork marker |
| IElevator CLSID/IID set | ChromiumDecryptor `.rdata` + source Settings.h | 2 (not a gate) | **no — app-bound-encryption lineage shared by Phemedrone-derived kits** |

**Lineage notes (why the placeholders were demoted).** The
`%BotToken%`/`%ChatID%` pair is a *generic* builder-placeholder
convention: the Antarctida kit's stub template uses the same names, so
they cannot identify Sentinel (this is the recorded demotion in
anchors.json — "generic builder placeholder shared with Antarctida
kit"). Identification therefore requires the `SentinelStealer`
namespace (the WPF builder assembly also names itself
`SentinelStealerBuilder`), the `SentinelPipe` IPC name, or the
`byt3d4sh` mutex credit. The ConfuserEx fork marker and the IElevator
CLSID set (shared app-bound-encryption lineage of Phemedrone-derived
kits) are likewise confined to support. The FP matrix records **no
foreign-suite hits** on the Sentinel corpus and no Sentinel hits outside
it — including a clean TP on the wider release-7z corpus
(`Resources/ChromiumDecryptor.dll` matching via the wide
`SentinelPipe`).

## 5. Extractor — `toolsrc/sentinelstealerextractor` (binary: `extractors/Sentinel`)

```
Usage:   extractors/Sentinel <sample-path>
Output:  [Sentinel] progress lines on stdout
         Sentinel_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Three component branches:

* **.NET stub/builder branch:** walks the `#US` heap (UTF-16LE).
  Template detection = `%BotToken%`/`%ChatID%` literals intact → variant
  `unbuilt_stub` with `placeholder_fields` + FilePatterns. Built sample =
  regex `\d{8,10}:[A-Za-z0-9_-]{30,}` → BotToken,
  `-100\d{6,10}` → ChatID (no trailing `\b` — surrounding bytes are
  length prefixes) → variant `built_sample`, IOCs emitted. The builder
  assembly is recognized as `builder` (the placeholder pair lives in its
  own `#US`).
* **Native DLL branch (`ChromiumDecryptor.dll`):** gate = wide
  `SentinelPipe`; reports variant `com_elevator_payload` with the
  `app_bound_encrypted_key` feature marker when present; no config on
  this side (credentials decrypted per-victim).
* Identification never uses the placeholder pair, the ConfuserEx marker
  or IElevator CLSIDs.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant
(unbuilt_stub | built_sample | builder | com_elevator_payload),
components[], config{fields{BotToken,ChatID,FilePatterns,…},
placeholder_fields[]}, crypto[], iocs{telegram_tokens[],
telegram_chats[], other[]}, notes`.

## 6. IOCs

**No live values in the template** (placeholders unpatched). Static
hunt markers:

| kind | value | source |
|---|---|---|
| named pipe | `\\.\pipe\SentinelPipe` | ChromiumDecryptor.dll @267202; BrowserInjector.cs:92 |
| mutex | `tuff_stealer_made_by_byt3d4sh` (hex `747566665F737465616C65725F6D6164655F62795F6279743364347368`) | MutexControl.cs |
| exfil API | `https://api.telegram.org/bot{BotToken}/sendDocument?chat_id={ChatID}` | stub source |
| grabber patterns | `*.txt`, `*seed*`, `*.dat`, `*.mafile` (size 5 MB, depth 2) | Settings.cs / stub `#US` |
| obfuscator | ConfuserEx fork (`Confuser.Core 1.6.0+447341964f`) | stub @753951 |
| author credit | `tuff_stealer_made_by_byt3d4sh` → **byt3d4sh**; repo x64assembler/SentinelGrabber | README / MutexControl.cs |

The builder references a token database (`hashed_bot_token` /
`hashed_chat_id` columns) but no DB file is present in the corpus.

## 7. Validation record

`work/validations/sentinel-stealer.json`:

* **Target:** the real `Stub/SentinelStealer.exe`; exit 0,
  `identified: true` — ConfuserEx stub template as `unbuilt_stub`
  (`%BotToken%`/`%ChatID%` `#US` placeholders @753872/@753894 +
  FilePatterns `*.txt,*seed*,*.dat,*.mafile`); config keys `fields`,
  `placeholder_fields`.
* **Builder coverage:** `SentinelStealerBuilder.dll` identified as
  `builder` (template pair in its `#US`).
* **Native payload coverage:** `ChromiumDecryptor.dll` identified as
  `com_elevator_payload` via wide `SentinelPipe` +
  `app_bound_encrypted_key`.
* **Built-sample path (fixture):** a simulated-builder fixture (real
  template bytes, placeholders replaced wide) → token
  `6123456789:AAEfake…` + chat `-100200300` recovered, IOCs emitted —
  replicating the analysis' verified round-trip.
* **Negative controls:** `AntarctidaStub.exe` — shares the generic
  `%BotToken%`/`%ChatID%` placeholder names → **NOT** identified (the
  gate requires the `SentinelStealer` namespace marker; this is the
  demotion in action); `RobloxPlayerLauncher.exe` → identified false,
  exit 0.
* **Build hygiene:** `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **ConfuserEx may hide anchors in real builds:** the shipped template's
   other strings are already encrypted; `%BotToken%` survives only in
   the *unpatched* template, and the mutex/pipe strings may be encrypted
   in a real victim's build — for those, rely on the `#Strings`
   namespace and the native DLL markers.
2. **Builder's token database unresolved:** only the strings
   (`bot_token/chat_id/hashed_*` columns) are known — the database
   location/format (remote HTTP endpoint or local store) was not found,
   so the builder's phone-home channel is uncharacterized.
3. **Builder apphost blindness:** `SentinelStealerBuilder.exe` is a
   native apphost with no family metadata of its own; a lone apphost
   triages as unclassified (the logic sits in
   `SentinelStealerBuilder.dll`).
4. **No built victim sample in corpus:** the built-sample extraction
   path is validated on a simulated-builder fixture, not a real
   distributed build.
5. **Shared-lineage ceiling:** the IElevator CLSID set and the
   `%BotToken%` convention are shared with the Phemedrone-derived
   cluster (incl. Antarctida) — never sufficient for Sentinel
   identification by design.
6. **v1.0.1-only coverage:** one kit version plus the source release;
   later releases could change placeholder names or the pipe name.
