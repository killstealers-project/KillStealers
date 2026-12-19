# RL Stealer (RLStealer) — family reference

RL STEALER is a .NET Framework 4.8 credential stealer whose *source* was
leaked/reversed and published by "Scarletta's Lounge" (credit files in
every directory, Telegram channel `t.me/+Tk_9OcuIuHE3YmZi`). It is a
rebuild of the open-source **44CALIBER** kit (same
`youknowcaliber` namespace, `zxczxczxc` staging-dir field and
wallet/messenger module set) that adds **StormKitty's encrypted-config
mechanism** (`Crypt.DecryptConfig("ENCRYPTED:…")` under the public
StormKitty PBKDF2/AES chain) and switches exfiltration to the Telegram
Bot API. The three sealed config values decrypt to a **live bot token /
chat id pair plus loot-zip password**; the extractor recovers them from
source or from the `#US` heap of a built stub.

## 1. Family overview

* **Name:** "RL STEALER" — the zip comment and Telegram caption are
  literally `================== RL STEALER =================`
  (Program.cs:82,172).
* **Lineage (two upstreams):**
  * **44CALIBER** (by Khainaaeh, Russian-language kit — the corpus also
    contains `44caliber-main-zip`): RL keeps the `youknowcaliber`
    namespace, the `zxczxczxc` staging-dir field and the
    wallet/messenger module set;
  * **StormKitty** (LimerBoy): RL adopts its encrypted-config convention
    — `ENCRYPTED:<base64>` AES-256-CBC values under the StormKitty
    PBKDF2 password/salt.
* **Language / runtime:** C#, .NET Framework **4.8** (`Stub.csproj`,
  `TargetFrameworkVersion v4.8`, StartupObject `youknowcaliber.Program`,
  AssemblyName `Stub`); Ionic.Zip vendored for the loot archive
  (password-protected, cp866 encoding, named `@<Country>.zip`).
* **Exfil:** Telegram Bot API — `sendDocument` multipart upload of the
  loot zip (see the URL-construction caveat in §3).
* **Components:** stub source only — full VS2022 solution
  (`RLStealer Source/RLStealer/`, 2.1 MB, 200 files); no built PE
  (bin/Debug empty), no builder, no panel.
* **Provenance/actor:** leaked/reversed by **Scarletta's Lounge**
  (`credits.txt`); the config carries a genuine bot credential (§6).
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory:

| path | size | sha256 | role |
|---|---|---|---|
| `RLStealer Source/RLStealer/` | 2.1 MB, 200 files | — | full VS2022 solution (source-only) |
| `Stub/youknowcaliber/Config.cs` | 73 L | `eadd90e763701b5aa9639907f76a5f4386f0befbb99a5e24c7cfabcbce736463` | encrypted config (Token/ID/P0ass) |
| `Stub/youknowcaliber/Crypt.cs` | 120 L | `e7eadf7deaea29779253fc38e5164487398203d55dde28d8907c4d53497df0b7` | AES config decryptor |
| `Stub/youknowcaliber/Program.cs` | 212 L | `584f775a05ed5dc2dfdadca861277b0c41f627e82b886a9ef8ebf193df465446` | orchestration + exfil |
| `credits.txt` | — | `c9ce3caafd0da7ffaf8fa72076fe3cd80a2162330bd16751de2ad289290afecc` | Scarletta's Lounge credit |

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch under
`source-codes/rlstealer-source-zip/` — a *leaked/reversed source drop*:
"This Stealer was reversed and published by Scarletta's Lounge …
https://t.me/+Tk_9OcuIuHE3YmZi" (credits.txt, repeated in every
directory). Upstreams: 44CALIBER by Khainaaeh (Discord-webhook stealer,
Russian README, also in corpus at `source-codes/44caliber-main-zip`);
StormKitty by LimerBoy (`github.com/LimerBoy/StormKitty` — implied by the
literal PBKDF2 password). All KillStealers deliverables were re-derived
by fresh static analysis of the solution; the config crypto was
re-verified by decrypting the three real ciphertexts
(`work/analysis/_w4a/rlstealer_config.py`).

## 3. Technical analysis

### Config storage

`Config.cs` statics (source-visible; in a shipped PE these are `ldstr`
literals in the **`#US` heap** as UTF-16LE with the `ENCRYPTED:` ASCII
prefix):

```csharp
Token  = Crypt.DecryptConfig("ENCRYPTED:2S3sXywQY8Ej39E4U8irlCn6m1QcQbX5ZYz/N6dZlMojuf+lsPzwXPI4yVhirDD1")  // TG bot token
ID     = Crypt.DecryptConfig("ENCRYPTED:POh1TyLky4LDaM3Fli+8Bg==")                                            // TG chat id
P0ass  = Crypt.DecryptConfig("ENCRYPTED:5KUjzvChqaWoQmc71U50bw==")                                            // loot zip password
```

Plaintext knobs: `VimeWorld=true`, `key="Ql9.9e"` (AES secret for Vime
data), `extensions[]` (grabber list), `sizefile`.

### Crypto — verified by real decryption

* **Config chain (StormKitty's):** AES-256-CBC (`RijndaelManaged`,
  KeySize 256, BlockSize 128, PKCS7); key+IV from
  **`Rfc2898DeriveBytes` (PBKDF2-HMAC-SHA1, 1000 iterations)**:
  * password (cryptKey) = ASCII of
    `https://github.com/LimerBoy/StormKitty` (Crypt.cs:77-117; hex
    `68747470733a2f2f6769746875622e636f6d2f4c696d6572426f792f53746f726d4b69747479`)
  * salt = `ff 40 bf 6f 17 03 71 77 e7 79 fc 70 4f 20 72 9c`
  * key = stream[0:32], IV = stream[32:48]; input = base64 after
    `ENCRYPTED:`.
* **Decrypted (verified this run, `_w4a/rlstealer_config.py`):**
  * Token → `7238983591:AAG3RbaYCzJZzPBwsgztumn-L1f_iA11d2k`
  * ID → `-4597293692`
  * P0ass → `12`
* **Secondary crypto:** `AES.EncryptStringAES` (sharedSecret `Ql9.9e`,
  own salt) encrypts VimeWorld loot (Vime.cs:37); browser data via DPAPI
  + AES-GCM (Chromium/Crypto.cs); Firefox via NSS
  `PK11SDR_Decrypt` (Decryptor.cs); URL constants are gzip+base64
  (`H4sIAAAA…` → `https://api.ipify.org/`, SystemInfo.cs — decompressed
  and verified).

### Exfiltration

Telegram `sendDocument` multipart upload of the password-protected loot
zip (`@<Country>.zip`, cp866 encoding). **Known quirk:** the address is
built as `Config.Token + "/sendDocument?chat_id="` — as shipped the token
is a bare `id:hash`, so the source as-is has a broken upload URL unless
`Token` were set to the full `https://api.telegram.org/bot…` URL;
possibly distributed builds carried full-URL tokens (unconfirmed, §8).
The decrypted IOC is still a genuine bot-credential shape.

## 4. YARA suite — `rules/rlstealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `Rlstealer_Suite` | 3 | the caption banner `================== RL STEALER =================` **or** the exact Token ciphertext literal (build-specific threat-intel match) |
| `Rlstealer_Suite_Support` | 1 | `2 of them`: `Scarletta's Lounge`, `zxczxczxc`, `youknowcaliber`, `Ql9.9e`, StormKitty PBKDF2 password bytes |

Anchor table (anchor → context → weight):

| anchor | context | weight | exclusive? |
|---|---|---|---|
| `================== RL STEALER =================` | zip comment + TG caption, Program.cs:82,172 | 3 | yes |
| `2S3sXywQY8Ej39E4U8irlCn6m1QcQbX5ZYz/N6dZlMojuf+lsPzwXPI4yVhirDD1` | Token ciphertext, Config.cs:7 | 3 | yes (build-specific) |
| `Scarletta's Lounge` | leak credits, credits.txt | 2 | yes (leaker brand) |
| `zxczxczxc` | staging dir field, Help.cs:66 | 1 (support) | **no — 44Caliber lineage** |
| `youknowcaliber` | root namespace | 1 (support) | **no — 44Caliber lineage** |
| `Ql9.9e` | Vime AES sharedSecret, Config.cs:15 | 1 (support) | **no — 44Caliber lineage** |
| `68 74 74 70 73 … 6b 69 74 74 79` (StormKitty URL bytes) | PBKDF2 password bytes, Crypt.cs:77 | 1 (support) | **no — StormKitty cluster (same bytes in PryntStealer StringsCrypt.cs)** |

**Lineage notes.** This family sits at the intersection of two lineages,
and both sets of shared constants are confined to the weight-1 supporting
rule:

* **44Caliber cluster:** `youknowcaliber`, `zxczxczxc` and `Ql9.9e` all
  appear verbatim in the 44caliber corpus — they identify the *upstream
  kit*, never RL.
* **StormKitty cluster:** the PBKDF2 password
  (`https://github.com/LimerBoy/StormKitty`), the 16-byte salt and the
  `ENCRYPTED:` prefix are the public StormKitty convention shared with
  PryntStealer (byte-identical in its StringsCrypt.cs) and UnixStealer
  V2. The nullpoint-stealer suite's demotion log
  (`work/demotion_log.json`) shows the *same* constants being demoted
  there for cross-family fires — i.e. the whole StormKitty-config cluster
  shares them; they are decryption material, never identification.
* The FP matrix records **no cross-family fires** for this suite in
  either direction (no RL rule fires outside the family corpus; no
  foreign suite fires on the RL source files).

## 5. Extractor — `toolsrc/rlstealerextractor` (binary: `extractors/RLStealer`)

```
Usage:   extractors/RLStealer <sample-path>
Output:  [RLStealer] progress lines on stdout
         RLStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification gates (unique:true in
corpus, ASCII or UTF-16LE): the `RL STEALER` caption banner, the leak
credit `Scarletta's Lounge`, and the exact Token ciphertext literal. The
44Caliber lineage tokens and the StormKitty PBKDF2/salt/`ENCRYPTED:`
constants are lineage-shared and never gate.

* **PE branch:** walks the `#US` heap, filters literals matching
  `^ENCRYPTED:[A-Za-z0-9+/=]+$`, decrypts each with the StormKitty chain
  (PBKDF2-HMAC-SHA1, password/salt above, 1000 iterations, 48-byte
  stream; AES-256-CBC, PKCS7 strip), and maps by field shape —
  Token (bot `id:hash`), ID (chat id), P0ass (zip password). Also picks
  up plaintext knobs.
* **Source branch:** parses `Config.cs`-style declarations for the same
  three sealed values + knobs; `credits.txt` content yields the
  Scarletta's Lounge / t.me channel IOC.

JSON output shape (shared grabberkit envelope): `tool, version,
input{path,size,sha256}, family, identified, variant, components[],
config{fields{token,id,p0ass,vimeworld,key,sizefile,…},
encrypted_values[{field,base64,plaintext,decrypted}]},
crypto[{scheme,kdf,key_hex,iv_hex,notes}],
iocs{telegram_tokens[],telegram_chats[],other[]}, notes`.

## 6. IOCs

**Live values (decrypted from the shipped source — genuine credentials,
not placeholders):**

| kind | value | source |
|---|---|---|
| Telegram bot token | `7238983591:AAG3RbaYCzJZzPBwsgztumn-L1f_iA11d2k` | Config.cs:7 ciphertext (decrypted) |
| Telegram chat id | `-4597293692` | Config.cs:9 ciphertext (decrypted) |
| loot zip password | `12` | Config.cs:11 ciphertext (decrypted) |
| leaker channel | `https://t.me/+Tk_9OcuIuHE3YmZi` (Scarletta's Lounge) | credits.txt |
| leaker brand | `Scarletta's Lounge` | credits.txt (every dir) |

Infrastructure: Telegram Bot API (`sendDocument`), ipify
(`https://api.ipify.org/`, gzip+base64-obfuscated in SystemInfo.cs).
Note the bot token/chat id are *this leaked build's* credentials —
whether the operator's bot is still live is unknown (static analysis
only).

## 7. Validation record

`work/validations/rlstealer.json`:

* **Target:** the real
  `RLStealer Source/RLStealer/Stub/youknowcaliber/Config.cs`; exit 0,
  `identified: true`.
* **Config keys:** `token, id, p0ass, vimeworld, key, sizefile,
  encrypted_values` — the three `Crypt.DecryptConfig` statics decrypted
  with the StormKitty PBKDF2/AES chain → Token
  `7238983591:AAG3RbaYCzJZzPBwsgztumn-L1f_iA11d2k`, ID `-4597293692`,
  P0ass `12` (all match the analysis decrypt-run) plus the plaintext
  knobs (`Ql9.9e`/VimeWorld/sizefile).
* **IOCs:** telegram_tokens + telegram_chats buckets populated with the
  decrypted pair; `credits.txt` → Scarletta's Lounge +
  `t.me/+Tk_9OcuIuHE3YmZi`.
* **PE `#US` path (synthetic fixture):** validated end-to-end on a
  synthetic .NET fixture carrying the **real kit ciphertexts** — all
  three values decrypted through the `#US` extraction path.
* **Negative control:** unrelated file → exit 0, `identified: false`.

## 8. Limitations & known gaps

1. **No compiled stub in corpus:** the `#US`-heap placement of the
   `ENCRYPTED:` literals is inferred (standard C# `ldstr` compilation),
   not byte-verified on a real RL binary — the PE path was proven on a
   synthetic fixture only (§7).
2. **Buggy upload-URL construction:** `Token + "/sendDocument?chat_id="`
   with a bare `id:hash` token is broken as shipped; whether distributed
   builds carried full-URL tokens is unconfirmed.
3. **Source may be incomplete:** `Help.GeoIP` is referenced but never
   assigned (compile would fail unless dead) — the leak is slightly
   incomplete or partially stripped.
4. **Single-build coverage:** the w3 ciphertext anchor is
   *build-specific* threat intel — a differently-configured RL build
   would rely on the caption banner alone.
5. **Dual-lineage ceiling:** a build stripped of the RL banner (leaving
   only 44Caliber tokens or StormKitty constants) scores
   44Caliber-lineage or StormKitty-lineage respectively, not RLStealer —
   by design.
6. **Live-credential caveat:** the decrypted bot token/chat id are real
   campaign-shape IOCs; treat as potentially live infrastructure, not
   kit-author demo values (unlike most kits in this corpus).
