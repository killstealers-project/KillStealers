# Collector Stealer v2.0.0 ("cracked by NCP") — family reference

Collector Stealer is a Russian-market C# stealer kit (2021 era) shipped as a
WinForms **builder** plus a self-hosted **PHP gate/panel**. The stub is
packed inside the .NET-Reactor-protected builder and never shipped
separately in this corpus. The builder takes a **Gate** domain (≤ 28 chars)
and a **Tag** (≤ 11 chars) plus a desktop-file-grabber toggle, and writes
them into the stub as **space-separated ASCII-hex string literals** — the
family's only obfuscation; there is no crypto anywhere in the kit. The stub
POSTs a ZIP containing `information.txt` ("Build name: <tag>",
"System hash: <hwid>" + password/cookie/card/2FA/wallet sections) as
multipart `fileToUpload` to the gate, which geo-resolves the victim
(ip-api.com), stores into MySQL and forwards the log to Telegram. This
corpus copy is the **cracked** build ("Collector Stealer cracked by NCP",
namespace `CollectorCrack`, cracker links lolz.guru/ncpdevelopment +
t.me/getmineteam); the original kit was sold on lolzteam.

## 1. Family overview

* **Lineage**: original kit sold on lolzteam (Russian market); this copy is
  cracked by **NCP** (`https://lolz.guru/ncpdevelopment`,
  `https://t.me/getmineteam`), assembly namespace `CollectorCrack`. Panel
  comments are Russian with profanity ("Да да коллектор, красавчик
  блять…") — original-author voice.
* **Versions covered**: v2.0.0 (builder title), 2021 era — the panel SQL
  dump is dated Feb 2021, on beget hosting.
* **Language/runtime**: builder = C# .NET WinForms x86 (4.47 MB),
  protected with **.NET Reactor** (sections `.sosatb0`/`.sosatb1`; the
  ~4.4 MB packed section holds the original assembly + stub). Panel = PHP
  (Twig templates, PDO/MySQL, Bootstrap-table).
* **Packer**: .NET Reactor on the builder; no packer documented for the
  stub (not present in corpus).
* **Panel credentials**: default `admin`/`admin` (dump.sql); DB
  `jkrefsewer_1`.
* **Components inventory**:

| role | path (under `collector-stealer-7z/Collector/`) | size | sha256 |
|---|---|---|---|
| builder (cracked, .NET Reactor) | `CollectorStealerBuilder v2.0.0.exe` | 4 474 368 | `01f8bbdf9b65a8181d96fa6472537f8194ecda04b902350bd435e04eca06a132` |
| gate | `COLLECTOR/collect.php` | 5 947 | `d086e6c837f0e295e749142e28114cc78f336b2eab4e9b93e1148831720f0486` |
| panel config | `COLLECTOR/config.php` | 661 | `0fbd084827b4021d21b7a02018e382f2c69817aed3466d0d27f4b449b11155ac` |
| schema | `COLLECTOR/dump.sql` (tables Information, users) | 2 409 | `b31ca96d774e4ecf05b98f6cfae36966c3ad9740c1fb0174780fc6947666f3e4` |
| panel | `COLLECTOR/index.php`, `app/DB.php`, `templates/*.twig`, composer vendor | — | `77f85de0…` / `fae25f8e…` |

No stub/built sample in corpus — the stub is packed inside the
Reactor-protected builder.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry
(`work/x/collector-stealer/collector-stealer-7z/`): cracked builder + full
PHP gate/panel source. Provenance from the material itself: builder title
"Collector Stealer cracked by NCP" with lolz.guru/ncpdevelopment +
t.me/getmineteam links; panel login template credits the NCP crack; the
`dump.sql` header (phpMyAdmin 4.9.7, beget hosting, Feb 2021) is the
original author's panel dump; `collect.php` comments are Russian. No
authored YARA/writeup/extractor shipped — all anchors and both extractor
paths (PE + PHP) were re-derived by fresh static analysis, byte-verified
against the builder `#US` heap, `config.php` and `collect.php`.

## 3. Technical analysis

### Config storage

* **Builder UI fields** (byte-verified from #US): `Gate` (domain,
  "Максимальная длина домена - 28 символов" — max 28 chars), `Tag`
  (max 11 chars), checkbox "Граббер файлов рабочего стола"
  (desktop-file grabber). Output via `SaveFileDialog` as `build.exe`
  ("Build is ready!").
* **Stub string encoding**: the stub stores its strings as
  **space-separated ASCII-hex Ldstrs**; the builder writes Gate/Tag in
  that hex form (inferred from the builder's own constants — stub packed,
  not byte-verifiable here). Builder-internal constants decoded from the
  real #US heap:
  * `71 77 65 72 74 79 75 69 6F 61 70 65 79 72 68 64 6E 66 71 32 6F 72 64 6A 66 2E 72 75`
    = `qwertyuioapeyrhdnfq2ordjf.ru` (default/example gate)
  * `48 61 63 6B` = `Hack`; `68 75 69 6F 70 71 61` = `huiopqj`;
    `44 65 73 6B 74 6F 70` = `Desktop`
* **Stub→gate protocol** (byte-verified from collect.php): POST multipart
  with file `fileToUpload` = ZIP containing `information.txt`:
  `Build name: <tag>`, `System hash: <hwid>`, then sections `System:`,
  `AutoFill:`, `Passwords:`, `Cookies:`, `Cards:`, `Authy (2FA)`,
  `Files:`, `FileZilla:`, `NordVPN:`, `Telegram:`, `Discord:`, `PSI:`,
  `Wallet:` (with `Atomic:` … `Authy` wallet count), `Pidgin:`, `Steam:`.
* **Panel config.php fields (exact)**: `DB_CONNECT{dsn,user,pass}`,
  `$TGsend` (bool), `$chat_id`, `$token` (Telegram bot token — high-value
  IOC), `$Dir='LOGS'`, `$repeats`.

### Crypto

**None.** No crypto in the panel (plaintext PHP); builder #US shows no
AES/RC4/X509 identifiers; config transport is a plaintext ZIP upload (not
even TLS enforced — `CURLOPT_SSL_VERIFYPEER false` on the Telegram send).
The gate URL in the stub is hex-ASCII-*encoded* (obfuscation, not
encryption).

### Data flow

```
operator: builder (Gate, Tag, grabber toggle) ──build.exe──▶ victim stub
victim stub ──POST multipart fileToUpload=ZIP{information.txt}──▶ collect.php
collect.php ──geo: ip-api.com/json/──▶ MySQL (Information table)
           └─api.telegram.org/bot<TOKEN>/sendDocument──▶ operator TG chat
panel (Twig/Bootstrap) ──DB_CONNECT──▶ MySQL ──▶ admin UI (default admin/admin)
```

## 4. YARA suite — `rules/collectorstealer_suite.yar`

Two rules, PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Detects what |
|---|---|---|---|
| `CollectorStealer_Suite` | 3 | high | `qwertyuioapeyrhdnfq2ordjf.ru` (default gate) ∨ `CollectorCrack` ∨ `Cracked by NCP` |
| `CollectorStealer_Suite_Support` | 1 | low | 2-of-5: `lolz.guru/ncpdevelopment`, `t.me/getmineteam`, `Collector Stealer` (wide), hex `{73 6f 73 61 74 62 30}` (.sosatb0), `System hash: ` |

Anchor table (analysis anchors.json):

| anchor | kind | context | weight |
|---|---|---|---|
| `qwertyuioapeyrhdnfq2ordjf.ru` | string | hex-ASCII Ldstr in builder #US (default/example gate); unique in whole corpus, both plain and hex form | 3 |
| `CollectorCrack` | string | cracked-build namespace + panel template branding | 3 |
| `Cracked by NCP` | string | builder title/#US | 3 |
| `lolz.guru/ncpdevelopment` | string | cracker forum thread link | 2 |
| `t.me/getmineteam` | string | cracker Telegram | 2 |
| `Collector Stealer` | wide | UTF-16 #US builder title (original kit name) | 2 |
| `73 6f 73 61 74 62 30` (`.sosatb0`) | hex | .NET Reactor section name | 1 — **supporting only** |
| `System hash: ` | string | log-format marker consumed by collect.php regex | 1 — **supporting only**, pair with `Build name: ` |

**Lineage notes.** No demotions were needed for this family in
`work/demotion_log.json` (no entry), but the shipped suite header
nevertheless quarantines two anchors as NOT family-exclusive:
`.sosatb0/.sosatb1` (**.NET Reactor markers are shared with every other
Reactor-protected kit** — weight 1, supporting only) and `System hash: `
(stealer-generic log-format pair). The FP matrix confirms the final suite
is clean: `CollectorStealer_Suite` + `CollectorStealer_Suite_Support` fire
only on the family's own builder (`CollectorStealerBuilder v2.0.0.exe`,
TP); **zero cross-family fires** in either direction.

## 5. Extractor — `toolsrc/collectorstealerextractor` (binary: `extractors/CollectorStealer`)

```
Usage:   extractors/CollectorStealer <sample-path>
Output:  [CollectorStealer] progress lines on stdout
         CollectorStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only, never executed, no
network, no writes outside the CWD JSON artifact. Dispatch: PE (`MZ`) →
`runPE`; otherwise text → `runPanel` (PHP artifacts).

* **PE identification gate**: weight-3 set (`CollectorCrack` ascii/wide ∨
  wide `Cracked by NCP` ∨ ascii default gate) **or** ≥ 2 of the weight-2
  cracker-infra/title markers; plus a **stub-side fallback** — the
  decoded hex-Ldstr set equals the documented kit constants
  (`qwertyuioapeyrhdnfq2ordjf.ru` + `Hack`/`huiopqj`/`Desktop`), which
  identifies a real-world caught stub that no longer carries the cracked
  builder strings. Miss → `identified:false`, exit 0.
* **Hex-Ldstr decode**: walks the `#US` heap, matches
  `^([0-9A-Fa-f]{2} )+[0-9A-Fa-f]{2}$`, decodes to ASCII; a decoded value
  that is a domain/≤28 chars/http URL becomes the **gate**, everything else
  is reported as stub constants. `.sosatb0/.sosatb1` PE sections →
  `packer` component (.NET Reactor; original assembly packed inside).
* **Variants** (PE): `builder` — when `CollectorCrack`/`Cracked by NCP`
  present: fields `gate_field=Gate`, `tag_field=Tag`,
  `default_gate` (from template constants), `stub_constants`; `stub` —
  the caught-stub branch: `gate` (decoded) + IOC, `tag` (≤ 11 chars),
  log-format note.
* **PHP artifacts** (`runPanel`): three gates — `collect.php`
  (`fileToUpload` + `information.txt` + `System hash:` → variant `gate`,
  IOCs ip-api.com + telegram sendDocument), `config.php`
  (`$TGsend`/`$repeats`/`$Dir`/`$chat_id` field set → variant
  `panel-config`, regex-extracts `db_dsn`, `db_user`, `db_pass`,
  `tg_chat_id`, `tg_token`, `dir`; Telegram-shaped token/chat values are
  promoted to IOCs), and `CollectorCrack` templates (variant
  `panel-template`). Cracker-infra IOCs
  (`https://lolz.guru/ncpdevelopment`, `https://t.me/getmineteam`) are
  emitted from both PE and PHP forms.
* Crypto block: `none` (hex-ASCII Ldstr obfuscation only; plaintext ZIP
  log upload).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,version,detail}],
config{fields{},stub_constants[]}, config_notes, crypto[{scheme,notes}],
iocs{telegram_tokens[],telegram_chats[],gates[],other[]}`. Variants ∈
{`builder`, `stub`, `gate`, `panel-config`, `panel-template`}.

Worked example (validation target, the cracked builder): identified via
`CollectorCrack`/`Cracked by NCP` + `.sosatb0/.sosatb1`; `default_gate =
qwertyuioapeyrhdnfq2ordjf.ru`; `gate_field`/`tag_field` UI fields; IOCs
lolz.guru + t.me/getmineteam.

## 6. IOCs

No live gate URL, webhook or bot token in corpus (placeholders only).

| kind | value | source file |
|---|---|---|
| infra | `https://lolz.guru/ncpdevelopment` (cracker forum thread) | builder #US |
| infra | `https://t.me/getmineteam` (cracker Telegram) | builder #US, `templates/main.twig`, `login.twig` |
| db | MySQL db `jkrefsewer_1`, beget hosting | `dump.sql` |
| cred | default panel login `admin`/`admin` | `dump.sql` |
| geo | `http://ip-api.com/json/` victim geo lookup | `collect.php` |
| tg-api | `https://api.telegram.org/bot<TOKEN>/sendDocument` (operator-supplied token) | `collect.php` |
| template | `qwertyuioapeyrhdnfq2ordjf.ru` default/example gate (do not block-list) | builder #US (hex-Ldstr) |

## 7. Validation record

`work/validations/collector-stealer.json`:

* **Target**:
  `work/x/collector-stealer/collector-stealer-7z/Collector/CollectorStealerBuilder v2.0.0.exe`
* **Exit 0, identified: true**; config keys: `default_gate`,
  `gate_field`, `tag_field`; IOCs: gates
  `https://lolz.guru/ncpdevelopment` + `https://t.me/getmineteam`; other
  `qwertyuioapeyrhdnfq2ordjf.ru`.
* Notes from the record: the cracked-by-NCP builder was identified via
  `CollectorCrack`/`Cracked by NCP` + `.sosatb0/.sosatb1` Reactor
  sections; the #US hex-Ldstr constants were decoded (default gate,
  `Hack`/`huiopqj`/`Desktop`); the panel side was validated on
  `config.php` (DB + TG fields) + `collect.php` (gate) + `main.twig`;
  no stub in corpus (packed inside builder).
* Suite matrix: both rules fire on the builder (TP); zero fires on any
  non-family file — the analysis anchor scan found `0 outside family`
  for every anchor, and the FP matrix records no cross-family fire.

## 8. Limitations & known gaps

1. **Stub internals not unpacked** — the stub is .NET-Reactor-packed
   inside the builder; the Gate/Tag hex-Ldstr injection mechanism is
   inferred from byte-verified builder constants and length limits
   (28/11 chars), not proven on a shipped stub. The extractor's
   `stub` variant is a designed-but-unexercised path.
2. `Hack` / `huiopqj` / `Desktop` hex-Ldstr purposes are unknown
   (probable path/marker constants of the desktop grabber).
3. **Anchors come from the cracked copy**: the original (non-cracked) kit
   likely used different builder strings; original-vintage builds may
   carry only `Collector Stealer`-era strings inside the Reactor blob —
   they would score weight-2/1 only.
4. The PHP-side rules match source text, not compiled webshells; a
   minified/obfuscated gate would evade the `collect.php` string gates
   (`fileToUpload` + `information.txt` + `System hash:`).
5. `dump.sql` credentials (`admin`/`admin`, db `jkrefsewer_1`) are
   template/original-author artifacts from 2021 — treat as historical,
   not live.
6. No sample of the Telegram-forwarding side exists with a real token;
   the `tg_token` field parse is validated against the placeholder only.
