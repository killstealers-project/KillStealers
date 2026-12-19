# WhiteSnake — family reference

WhiteSnake is a full-stack stealer kit by **Tr0uble** (credited in
`CLR-Builder.exe`: "CLR Hosting builder for WhiteSnake by Tr0uble") with
an actor signing identity `O=WhiteSnake, OU=WS, CN=Enrico Pucci,
whitesnake_official@tutanota.com`. The victim stub is .NET (2.0/4.7
`Stub-20`/`Stub-47` templates, plus a Linux `Stub.py`); the builder is a
Python 3.9 eel GUI wrapped in PyInstaller + PyArmor (`dumper.exe`); a
Flask/peewee **C2 server** ships as `server.zip`; and a 37-node hardcoded
C2 fleet defaults the `[C2_LIST]` config. The stub's whole config is a set
of **bracketed placeholder strings in the .NET `#US` heap** — 25 slots
including 15 clipper wallet addresses — text-replaced by the builder.
Capabilities include a foreground-armed keylogger, a 15-coin crypto
clipper, Telegram exfil, **Tor hidden-service C2**, WebDAV upload,
OpenSSH reverse tunnels, wifi-key dump, USB/local-user spread, anti-VM,
and RSA+RC4-encrypted `.wsr` report containers. The extractor walks the
`#US` heap for the placeholder slots and decrypts `WSR$`/`LWSR$` report
containers (tail-appended 16-byte RC4 key, verified round-trip on real
bytes).

## 1. Family overview

* **Lineage/brand:** "WhiteSnake" — brand across `install.cmd`, server.zip,
  the CLR-Builder banner, and the embedded certificate CN/O. Author
  "Tr0uble"; actor identity "Enrico Pucci" (JoJo reference) at
  `whitesnake_official@tutanota.com`.
* **Versions covered:** this one shipped distribution (cert valid
  2023-09-19 → 2024-02-19; Tor bundle v0.4.5.10 pinned).
* **Language/runtime:** victim stubs **C#/.NET 2.0 and 4.7** (PE32 GUI,
  Mono/.Net headers, unobfuscated IL); Linux stub **Python**; builder
  **Python 3.9 + PyInstaller + PyArmor + eel**; CLR hosting components
  native + pythonnet; C2 **Python/Flask + peewee/SQLite**.
* **Packers:** PyArmor on the builder (`pyarmor_runtimes`,
  `_pytransform.dll`); **none on the .NET stubs**; sigthief-style cert
  signing with the embedded WhiteSnake certificate.
* **Stub capabilities:** profile collection, keylogger (`WHKEYBOARDLL`),
  crypto-**clipper with 15 configurable wallet addresses**, Telegram exfil
  (bot token/chat id), **Tor hidden-service C2** (downloads
  tor-expert-bundle v0.4.5.10 from github matinrco), WebDAV upload to
  hardcoded C2 nodes, OpenSSH reverse tunnels, wifi key dump (netsh),
  USB/local-user spread, anti-VM, fake message box, file pumper, RSA+RC4
  log encryption.
* **Builder outputs** (builder.html): exe/scr/com/cmd/pif/bat/vbs/wsf/hta/
  py/msi/doc/docm/xls/xll/xlsm (Windows), sh/py (Linux), and a **PyPI
  module upload vector (supply-chain)**; resident or non-resident; signs
  with the embedded WhiteSnake cert.
* **Component inventory** (under
  `x/source-codes/whitesnakestealer-7z/Win32.WhiteSnakeStealer/`):

| file | role | size | sha256 |
|---|---|---|---|
| `install.cmd` | installer (Defender exclusions, VBAWarnings reg keys, copies to `%LocalAppData%\WhiteSnake`) | — | — |
| `data/main/dumper.exe` | PyInstaller+PyArmor builder (PE32 console, 5 sections, embedded certs) | 8,001,600 | `ef02298f16a04f0a3b57fda0d5c26049f2027ecce82e7bd409bc3319ca5e0434` |
| `data/main/lib/Stub-20` | .NET 2.0 victim stub (PE32 GUI, 3 sections) | 99,328 | `a10796801d97e129d26d333bc3290bccab4759f9453ed4e43e0ba4b855e8cf97` |
| `data/main/lib/Stub-47` | .NET 4.7 victim stub | 99,328 | `f61effe69c05210a2db7bea2746614259143292e294dc0ea5e64a05bf48a9872` |
| `data/main/lib/Stub.py` | Linux stub source (minified, placeholders) | 3,684 | `345614270c4c02ecd133288eccf8d9943e8c73e40414d7c9ec8af47acfdc35ee` |
| `data/main/lib/CLR-Builder.exe` | CLR hosting builder (native, 5 sections) | — | `fe65ed181d2eab16ac75dbee79f2d50318c3122d4b3dd570df1b74974ba5a0aa` |
| `data/main/lib/CLR-Stub.exe` | CLR hosting stub (native, 4 sections) | — | `41dd300a757e78edc4936013fdabaf6447604f7b3460b3ea8d231f09184c59f5` |
| `data/main/lib/DecryptLib.dll` | kit-side library (carries family brand strings) | — | — |
| `data/main/lib/server.zip` | WhiteSnake C2 server (flask+peewee, sqlite) | 18,159 | `2f831fac9dff33bc34a42eea51d5ffe15acbc3f56fdbf1c50ea75fe445b07925` |
| `data/main/lib/nodes.txt` | **37 hardcoded C2 node URLs** (the `[C2_LIST]` default) | — | — |
| `data/main/certificate.cer` | signing cert blob | 1,534 | `dc4a61b571dc8306938cdd31fe0c294c2a63695df32791441a5ce4a51d9bcb8a` |
| `data/main/instructions_windows.xml` / `_linux.xml` | `[COMMANDS]` XML templates (file-grab lists) | — | `687545…` / `4da9f17…` |
| `data/main/lib/stub.docm` / `stub.xlsm` | empty Office macro dropper templates | — | `7cfea1e4…` / `a0203be0…` |
| `data/main/templates/builder.html` | builder web UI (eel) | — | — |
| `data/main/templates/lib/js/WS_script.js`, `config.json` | kit-side template assets (brand carriers) | — | — |

builder=true, stub=true, panel=true.

## 2. Kit provenance

Shipped builder distribution (not a bare source leak): installer script,
builder EXE, stub templates for three runtimes, C2 server, cert, Office
dropper templates. Attribution is unusually rich:

* Author credit: "CLR Hosting builder for WhiteSnake by Tr0uble"
  (`CLR-Builder.exe`).
* Signing identity: self-signed cert
  `C=US/ST=United States/L=Los Angeles/O=WhiteSnake/OU=WS/CN=Enrico
  Pucci/emailAddress=whitesnake_official@tutanota.com`, valid
  2023-09-19 → 2024-02-19, embedded in the dumper.exe tail
  (DER at 0x7a11bd).
* `install.cmd` installs the builder: Defender exclusions,
  `VBAWarnings` registry keys, copy to `%LocalAppData%\WhiteSnake`.
* The C2 fleet (`nodes.txt`) is baked into the kit — 37 URLs across
  OVH/Hetzner/Oracle/DigitalOcean/Aliyun-style hosting (§6).

The corpus arrived inside the Ultimate-Stealer-Collection batch under
`x/source-codes/whitesnakestealer-7z/`; no authored YARA/writeup shipped;
all deliverables re-derived by fresh static analysis (W5-a), including a
hand-parsed CLR metadata walk and a PyInstaller CArchive extraction of
the PyArmor-obfuscated builder.

## 3. Technical analysis

### Config storage — placeholder slots in the #US heap

The victim stub's config is **plain UTF-16LE placeholder literals in the
.NET `#US` metadata heap** (Stub-20 heap: 16,012 B at file offset
0x11ff8), text-replaced by the builder. The verified slot set:

```
[TAG] [TOKEN] [CHATID] [STUB_VERSION] [CUSTOM_C2] [C2_LIST] [COMMANDS]
[RSA_PUB] [AUTO_KEYLOGGER] [CLIPPER_ENABLED]
[CLIPPER_BTC_WALLET] [CLIPPER_ETH_WALLET] [CLIPPER_XMR_WALLET] [CLIPPER_LTC_WALLET]
[CLIPPER_DOGE_WALLET] [CLIPPER_BCH_WALLET] [CLIPPER_ZEC_WALLET] [CLIPPER_TRX_WALLET]
[CLIPPER_XRP_WALLET] [CLIPPER_DASH_WALLET] [CLIPPER_NEO_WALLET] [CLIPPER_XLM_WALLET]
[CLIPPER_BNB_WALLET] [CLIPPER_SOL_WALLET] [CLIPPER_ALG_WALLET]
```

(15 clipper coins: BTC ETH XMR LTC DOGE BCH ZEC TRX XRP DASH NEO XLM BNB
SOL ALG.) Fixed strings that survive every build:
`https://api.telegram.org/bot{0}/sendMessage`,
`http://127.0.0.1:18772/handleOpenWSR?r=`,
`http://127.0.0.1:21325/enumerate`, `{0}_{1}@{2}_report.wsr`, `WSR$`,
`HiddenServicePort 80 127.0.0.1:{0}`, the tor URLs, and 3×64-hex
constants (§4). Linux `Stub.py` uses the same placeholders as plain
constants (L29-34: `V='[TAG]'`, `i='[CHATID]'`, `j='[TOKEN]'`,
`k='[COMMANDS]'`, `l='[STUB_VERSION]'`, `m='''[C2_LIST]'''.splitlines()`).

Builder↔stub coupling: `dumper.exe` is PyArmor-obfuscated, so the exact
replacement/compile flow is inferred (not decompiled) from the
placeholder set surviving unaltered in the shipped templates plus
builder.html fields (telegram_token, telegram_chat_id, build_tag,
loader_urls, clipper wallets, instructions XML, rsa_public) — evidenced
strongly enough for the extraction design below, but see §8.

### Crypto — the .wsr report container (verified on real bytes)

```
file = 'WSR$' (.NET) / 'LWSR$' (Linux) || RC4(gzip(zip-report)) || random 16-byte RC4 key (plaintext, appended at tail)
```

RC4 is standard KSA+PRGA (`Stub.py` L39-44 `o()`), key =
`secrets.token_bytes(16)`. **Verified round-trip** on real corpus bytes:
encrypting the first 2000 B of `instructions_windows.xml` with the exact
`r()` logic, then the inverse (magic check, split the 16-byte tail key,
RC4-decrypt, gunzip) recovered the exact original bytes. The "RSA+RC4"
builder option additionally RSA-encrypts the 16-byte RC4 key with the
per-client `[RSA_PUB]`; the C2 server (`server.zip` `core/db.py`)
stores per-client `rsa_public_key` (md5) + `rsa_private_key` and decrypts
reports server-side.

Tor C2: the stub fetches the tor expert bundle, writes
`tor\torrc.txt`, runs a hidden service
(`HiddenServicePort 80 127.0.0.1:{0}`).

## 4. YARA suite — `rules/whitesnake_suite.yar`

2 public rules, `meta.family = "WhiteSnake Stealer"`. No PE guard — the
brand/placeholder anchors are plain text and the kit ships Python
sources, scripts and .NET binaries alike.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `Whitesnake_Suite` | 3 (high conf.) | any of: `WhiteSnake` brand, `WSR$` report magic, `[C2_LIST]` placeholder, `Enrico Pucci` actor cert CN | 1-of-4 |
| `Whitesnake_Suite_Support` | 1 (low conf.) | 2-of-6: `handleOpenWSR` local endpoint, tor-expert-bundle v0.4.5.10 URL, hex constant `4644D2…AD27`, Tr0uble banner, C2 node `http://37.252.188.127:8080`, `pyarmor_runtimes` | 2-of-6 |

Anchor table (from `work/analysis/whitesnake/anchors.json`; all verified
against 7 other family corpora with zero hits):

| anchor | kind | context | weight |
|---|---|---|---|
| `WhiteSnake` / `whitesnake` | string | brand across install.cmd, server.zip, dumper strings, cert CN/O, CLR-Builder | 3 |
| `WSR$` / `LWSR$` | string | report-container magic (`Stub.py` L88; #US heaps) — short, combine with brand/placeholder set | 3 |
| `[C2_LIST]` (+ full placeholder set) | string | #US heaps of Stub-20/47 + Stub.py L34; any two of the set is a definitive builder-template signature | 3 |
| `Enrico Pucci` / `whitesnake_official@tutanota.com` | string | self-signed cert subject in dumper.exe tail (DER 0x7a11bd) | 3 |
| `http://127.0.0.1:18772/handleOpenWSR?r=` | string | local report-open handler (#US + Stub.py L97) | 2 |
| `https://github.com/matinrco/tor/…/tor-expert-bundle-v0.4.5.10.zip` | string | Tor hidden-service C2 staging download | 2 |
| `4644D25C…E993AD27`, `8688D249…D7FFB21`, `F9CD20F9…BC053B1` | string | 3×64-hex (32-byte) constants in Stub-20/47 heaps — purpose unverified | 2 |
| `CLR Hosting builder for WhiteSnake by Tr0uble` | string | CLR-Builder.exe banner | 2 |
| `http://37.252.188.127:8080` (+ 36 more in nodes.txt) | string | hardcoded C2 fleet | 2 |
| `CollectProfile` / `<ProcessCommand>g__CollectProfile\|6_0` | string | compiler-generated names in Stub-20/47 | 2 |
| `pyarmor_runtimes` | string | PyArmor marker in dumper.exe `s_main` entry | 1 |

**Lineage notes:** no demotions are recorded for this family in
`work/demotion_log.json`. The single anchor demoted to supporting-only by
design (per the suite header): **`pyarmor_runtimes`** — a generic PyArmor
runtime marker shared with any PyArmor-protected kit; it never identifies
alone. FP matrix (`work/fp_matrix.json`): `Whitesnake_Suite` fires on 7
files of the family's own distribution — `dumper.exe`, `CLR-Builder.exe`,
`DecryptLib.dll`, `Stub.py`, `templates/lib/js/WS_script.js`,
`templates/lib/js/config.json`, `install.cmd` — and on **nothing else**
across the whole corpus; no other suite fires on the WhiteSnake corpus
(zero fires in either direction).

## 5. Extractor — `toolsrc/whitesnakeextractor` (binary: `extractors/Whitesnake`)

```
Usage:   extractors/Whitesnake <sample-path>
Output:  [WhiteSnake] progress lines on stdout
         WhiteSnake_extractor_output.json in the CWD, announced with
         KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for identified:false)
         2 = usage, 1 = operational failure
```

Go (grabberkit scaffold: PE/CLR metadata walker, RC4, gzip, zip readers).
Static parse only. Four input branches:

* **`.wsr` report container** (file starts with `WSR$`/`LWSR$`):
  tail 16 bytes = RC4 key, middle = RC4(gzip(zip)) → decrypt, gunzip,
  list zip entries (`report_container{magic, encrypted, gunzipped,
  zip_entries[], rc4_key_hex}`); variant `wsr_report`. Broken containers
  are reported with a config note instead of failing.
* **.NET PE** (`#US` heap walk): identification via the template
  signature — ≥2 known bracketed placeholder slots, or the `WSR$` +
  `handleOpenWSR` fixed-constants pair.
  * Placeholders intact → variant `unbuilt_stub`: emits the placeholder
    list as `placeholder_fields` and maps each slot to a field name
    (`[TAG]→tag`, `[TOKEN]→telegram_bot_token`, …, plus any
    `[CLIPPER_<COIN>_WALLET]`).
  * Placeholders replaced → variant `built_sample`: collects operator
    values from the same slots (tag, TG token/chat id, C2 list,
    commands XML, RSA pub, keylogger/clipper toggles, 15 clipper
    wallets) and registers token/webhook/wallet IOCs.
  * The .NET runtime flavor is read from the metadata version string
    into `components[].version`.
  * Generic `[0-9A-F]{64}` constants in the `#Strings` heap are collected
    as `embedded_hex_constants` (the 3 documented 32-byte constants are
    among them — 7 in the shipped template); tor staging URL and local
    endpoints are emitted as notes-level IOCs.
* **Native PE** (builder side): identification via `Enrico Pucci` cert
  identity, the Tr0uble banner, ≥2 `WhiteSnake` brand hits, or ≥3 of the
  37 hardcoded C2 fleet URLs (all matching fleet URLs are added as
  IOCs); variant `builder`.
* **Text input** (`Stub.py`, `install.cmd`, nodes.txt): the Linux stub
  source → `unbuilt_stub_source` with the placeholder constants;
  `nodes.txt` → the 37-node C2 fleet IOCs; scripts → `script` variant.

**JSON output shape** (`grabberkit.Report`): `tool, version,
input{path,size,sha256}, family, identified, variant, components[{type,
version, detail}], config{fields{}, placeholder_fields[],
embedded_hex_constants[], report_container{}, config_notes}, crypto[{scheme,
key_hex, notes}], iocs{c2[], gates[], telegram_tokens[]…}`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **C2 fleet** | 37 node URLs: `http://37.252.188.127:8080`, `http://54.37.196.189:80`, `http://163.172.255.114:9080`, `http://206.189.109.146:80`, `http://217.145.238.175:80`, `https://164.90.185.9:443`, `http://116.202.101.219:8080`, `http://141.94.175.31:8098`, `http://178.202.210.24:8080`, `http://193.142.58.127:80`, `http://185.217.98.121:8080`, `http://185.217.98.121:80`, `https://185.217.98.121:443`, `http://129.159.134.19:8080`, `http://192.99.44.107:8080`, `https://64.227.21.98:443`, `http://107.161.20.142:8080`, `https://192.99.196.191:443`, `http://74.208.179.68:7777`, `http://205.185.123.66:8080`, `http://23.224.102.6:8001`, `http://5.78.94.110:8009`, `https://44.228.161.50:443`, `http://139.180.219.171:8080`, `http://104.160.191.14:8080`, `http://139.84.231.199:8080`, `http://124.223.67.212:5555`, `http://103.198.138.42:8080`, `http://45.61.136.13:80`, `http://216.250.190.139:80`, `http://47.96.78.224:8080`, `http://168.138.211.88:8099`, `http://116.196.97.232:8080`, `https://52.198.74.149:443`, `https://57.180.142.64:443`, `https://138.2.92.67:443`, `http://39.96.33.40:8080`, `http://154.31.165.232:80` | `lib/nodes.txt` |
| actor certificate | `O=WhiteSnake/OU=WS/CN=Enrico Pucci/emailAddress=whitesnake_official@tutanota.com`, self-signed, 2023-09-19 → 2024-02-19 | dumper.exe tail @0x7a11bd |
| Tor staging | `https://github.com/matinrco/tor/releases/download/v0.4.5.10/tor-expert-bundle-v0.4.5.10.zip` | Stub-20 #US |
| local endpoints | `http://127.0.0.1:18772/handleOpenWSR?r=`, `http://127.0.0.1:21325/enumerate` | Stub-20 #US |
| TG exfil API | `https://api.telegram.org/bot{0}/sendMessage` (fixed) + `[TOKEN]`/`[CHATID]` slots | Stub-20 #US |
| report artifacts | `{tag}_{version}@{victim}_report.wsr` files; magic `WSR$`/`LWSR$` | Stub-20 #US, Stub.py |
| persistence/install | `%LocalAppData%\WhiteSnake` copy; Defender exclusions; VBAWarnings reg keys | install.cmd |

No live operator TG tokens exist in the corpus (the builder distribution
is unbuilt; `[TOKEN]` placeholder intact).

## 7. Validation record

From `work/validations/whitesnake.json`:

* **Target:** real corpus `.NET` stub `Stub-20` — `identified: true`,
  exit 0, built: true, variant `unbuilt_stub` with **39 intact #US
  placeholder slots** (incl. the 15 CLIPPER wallet slots) and the
  64-hex constants (7 found by the generic scan) reported under
  `fields` / `placeholder_fields` / `embedded_hex_constants`. The same
  path identifies `Stub-47`.
* **`Stub.py`** → `unbuilt_stub_source`; **`dumper.exe`** (Enrico Pucci
  cert) and **`CLR-Builder.exe`** (Tr0uble banner) → `builder`;
  **`install.cmd`** → `script`; **`nodes.txt`** → the 37-node C2 fleet
  IOCs (gates).
* **`.wsr` report-container path validated on a synthetic fixture**
  (RC4 tail key + gunzip → 3-entry zip listing, round-trip per analysis
  §4).
* **Negative control:** `AntarctidaStub.exe` → `identified: false`,
  exit 0.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Builder logic not decompiled** — `dumper.exe` is PyArmor-obfuscated;
   the exact placeholder-replacement/compilation flow (how `[COMMANDS]`
   XML is embedded, whether #US is patched in place or the assembly is
   rebuilt) is inferred from the surviving template set +
   builder.html fields.
2. **`certificate.cer` does not parse as X.509** (DER and PEM both fail
   via openssl) — likely a wrapped/proprietary blob for the
   sigthief-style signing path; only the parseable cert embedded in the
   dumper.exe tail is confirmed.
3. **Three 32-byte hex constants unexplained** — likely RSA/AES material
   or integrity hashes; they remain unique anchors but their purpose is
   unverified.
4. **Built-sample leg is fixture-validated only** — the corpus contains
   no operator-built stub, so the "collect operator values from the same
   #US slots" path was exercised on templates/synthetic fixtures, not on
   a real built sample; the `.wsr` path likewise.
5. **C2 fleet age:** the 37 node URLs are hardcoded 2023-era kit
   defaults; treat them as historical/hunting indicators, not
   necessarily live endpoints.
6. **Server-side behavior out of scope** — `server.zip` (clients/
   reports/clipper/seeds models, RSA key management, per-client report
   decryption) is documented but not part of the triage pipeline; the
   "seeds" table implies seed-phrase extraction targeting defined by the
   operator's `[COMMANDS]` XML.
