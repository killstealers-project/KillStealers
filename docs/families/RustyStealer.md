# RustyStealer

## 1. Overview

RustyStealer is a Rust-based credential-stealer / RAT family tracked by
MalwareBazaar under the `RustyStealer` signature (1,600+ tagged samples;
first seen January 2024 per Netskope Threat Labs, with earlier lineage
documented since 2021). Publicly it is best known as the initial-access
vector of the Ymir ransomware: in the July 2024 incident Kaspersky GERT
described (Colombia), RustyStealer harvested employee credentials two days
before Ymir was deployed, with the operators using qTox for coordination
and WinRM/PowerShell for lateral movement.

The kit analyzed here (10 MalwareBazaar samples, pulled 2026-12) is not a
single stub but a **full toolchain** of independent Rust components built
from one toolchain fingerprint (`rustc 0ef1bc386059596dada8fb65b50425aab2ea637a`,
build-box paths `/root/rat/...` and `/home/rsdev/...`):

| Component | Role | C2 / exfil |
|---|---|---|
| llm-telegram-dropper | file-collecting agent whose next action is decided by an LLM (Groq API) and which reports over Telegram bots (`sendDocument`, `file.zip`) | api.telegram.org + api.groq.com |
| td-pool-agent | WebSocket/HTTPS RAT client ("TD" agent): pool-based C2 on a Cloudflare Worker, tunneling (ws/https/tcp/udp), fileless `memrun` execution, shell, watchdog | `https://td-pool-01.f1push-eino.workers.dev/pool` + `/Q1fc8a9OCb7AsC6f/` gates |
| panel-rat | HTTP panel RAT: registers, polls tasks, posts results, runs powershell/cmd, AES-encrypted traffic | `209.222.251.44:443` (`/reg`, `/tasks/`, `/results/`) |
| shell-agent | minimal reverse shell piping cmd.exe stdio over raw TCP | `152.53.103.59:8443` |
| github-c2-agent | GitHub-as-C2: pulls `command.txt` from a private repo via the contents API, executes, uploads screenshots/results back | repo `archii-thakur22/ferangiiA` + ghp_ token |
| pack-crypt-loader | crypter/bundler: AES-GCM (BCrypt) payload in RCDATA + 8 MB overlay blob, XOR-0xA7 string layer, Defender-exclusion deployment, `loadpe` self-hollowing with disk-drop fallback | embedded payloads (AES-GCM) |
| memory-loader-dll | DWrite sideloading shell (`memory_loader.dll`, fake `DWriteCreateFactory(W)` exports) mapping a hex-encoded payload PE (752 KB, itself an AV-aware Rust loader) | n/a (loader) |
| rdp-rat-core | the heavyweight agent ("rdp_child"): complete client-side RDP stack (tpkt/x224/mcs/dynvc/gfx, credssp+sspi), DXGI screen capture, webcam (nokhwa), microphone (cpal), keylogger, browser/wallet/steam inventory, file manager, proxy/tunnel, HTTP/3 (quinn) + WebSocket transports, DoH | runtime-fed (pipe) |
| operator-console | egui admin panel listing agents (hostname/os/user/cpu/ram/ip/last_seen) with live remote mouse/keyboard | `ws://` c2 chosen at runtime, `/api/agents` |
| upx-delivery-form | UPX-packed crypter builds (x64 standard, x86 with a stripped UPX trailer) | embedded (AES-GCM) |

The component spread explains the family's long MalwareBazaar tail: the tag
catches everything from a 339 KB reverse shell to an 18 MB multi-payload
crypter build.

## 2. Provenance

- Samples: 10 sha256-named MalwareBazaar pulls (AES zips, password
  `infected`), tagged `RustyStealer`, collected 2026-12.
- Compile timestamps: 2026-09-01 through 2026-12-16 (one forged future
  timestamp, 2049, on the pack-crypt loader).
- One build (`bf9b43f9`) is Authenticode-signed with a valid Sectigo EV
  certificate for "Fishing Mapp Oy" (Private Organization, Keski-Suomi,
  FI; serial segment 2992708-8, valid 2026-11-12 → 2027-11-12) - almost
  certainly an abused/stolen code-signing identity, a high-value IOC.
- Builder fingerprints: cargo paths `/home/rsdev/.cargo/...` (dropper) and
  `/root/rat/op/target/x86_64-pc-windows-gnu/...` (console) tie the
  components to one operator toolchain ("rat/op").
- Public references: Kaspersky Securelist, "Ymir: new stealthy ransomware
  in the wild" (2024-11); BleepingComputer coverage of the same incident;
  Netskope Threat Labs RustyStealer library entry; MalwareBazaar tag page.

## 3. Technical analysis (config storage, all offsets static-verified)

The kit stores its configuration as ordinary Rust statics; every component
is reversible from the raw bytes:

- **Rust &str table.** All config strings live in `.rdata` as
  `(VA ptr, len)` 16-byte slots; rebuilding the slot table yields the
  per-component string inventory (tokens, URLs, endpoints).
- **llm-telegram-dropper** (`0af1f878`, offsets 0x5505f7/0x550d70/0x550cb0):
  two Telegram bot tokens, a Groq API key (`gsk_...`, 56 chars), and the
  LLM tool schema - the system prompt (Russian: "You are an agent for
  working with files. Use only the tool zip_and_send_all_folders") lets
  the model drive `zip_and_send_all_folders` exfiltration. Sources:
  `src/main.rs`, `src/deks.rs`, `src/brows.rs`.
- **td-pool-agent** (`9b37d451`): a fixed-width builder slot at 0x121e4a -
  `@@TDBOOT@@` followed by the space-padded pool URL
  `https://td-pool-01.f1push-eino.workers.dev/pool` (0x22 bytes); the
  gate secret `/Q1fc8a9OCb7AsC6f/` (0x121589 area) with `poolGate`,
  `wsGate`, `httpsGate?op=poll|stream|open|data`, `wsTunnel` endpoints;
  the default gate token `ChangeMe_GateToken_9f3K` (0x11ff75); `TD_*`
  env overrides (TD_TOKEN, TD_HOST, TD_WSPATH, TD_WSPORT, TD_CDN, ...);
  persistence `schtasks /create /f /tn WinNetCacheSvc /sc minute /mo 10`
  + Run-key + `BootOnStart`; mutex `Global\TdAgentSingleInstance`;
  masquerade into `C:\Windows\System32\` as svchost/conhost/notepad/
  dllhost; a fake `HTTP/1.0 200 OK` gate response; and a `td-enc-v1`
  framed protocol (HELLO/x86_64/INFO/EXE/VIA/PROJ, SHSTART/SHIN/SHEND
  shell streaming, TASK/DOWNLOAD, memrun fileless execution).
- **panel-rat** (`bf9b43f9`, 0x1c797f area): host `209.222.251.44` and
  port `443` as adjacent &str slots; URL builders for `/reg`, `/tasks/`,
  `/results/`; a base64 AES-256 key `b9mspwefOV2NSHH8+NzBZbhnddgeYCJRnQtPZpQMHUg=`
  (44 chars); `-Command`/`powershell.exe`/`cmd.exe` execution; EV-signed
  as above.
- **shell-agent** (`ac0fae83`): the host &str slot (13 bytes) is directly
  followed by the `format!("{}:{}")` argument pair - the u16 port value
  (8443 = 0x20fb) at slot+0x10 with the `:` literal at slot+0x14 -
  statically recoverable without running the binary.
- **github-c2-agent** (`e7ef89ce`, 0xfd7ee-0xfd84e): `archii-thakur22` +
  `ferangiiA` &str slots feeding the
  `https://api.github.com/repos/{owner}/{repo}/contents/` template; a
  classic GitHub PAT (`ghp_...`, 40 chars at 0xfd5b0; sha256 of the token
  value f78f6af4aa81198ecd68f21bc5f2910cabc5c6a491034c9feac2da7f6d41600a -
  full value in the extractor JSON artifact); `command.txt` fetch, cd/exec
  command handling, `_screenshot.png` upload, `api.ipify.org` IP check,
  a `struct StorageItem` serde model, and the PowerShell
  `'; $args = '--headless "'` trick.
- **pack-crypt-loader** (`d7727129`): loader sources `src/main.rs`,
  `loadpe_child.rs`, `exec_spawn.rs`, `bundle_deploy.rs`,
  `entropy_codec.rs`; AES-GCM via BCrypt (`ChainingModeGCM`); the payload
  RCDATA is located by the concatenated lookup string `46654UBKQR`
  (resource type `UBKQR`, id 46654, 1.8 MB ciphertext) plus an 8 MB
  overlay blob (16-byte block structure - block-cipher ECB-style repeats
  over zero runs in the entropy-coded layer); every sensitive string is
  single-byte XOR 0xA7 (`SOFTWARE\Microsoft\Windows Defender\Exclusions\
  {Processes,Paths}`, `PE_STUB_DEBUG`, `pe_stub_spawn.log`, ...); the
  `PE_STUB_*` env knobs (SPAWN, SKIP_INPROC, FORCE_DISK, LOADPE_SELF,
  DEFENDER_*, WAIT_CHILD, DISK_*) drive an in-proc-map / self-hollow /
  disk-drop decision tree, including `Add-MpPreference` exclusion
  scripts and a `runas`/`-EncodedCommand` path; a 480 KB CONFIG resource
  of 864 identical manifest blocks is padding.
- **memory-loader-dll** (`42f6ad25`): internal name `memory_loader.dll`,
  fake `DWriteCreateFactory(W)` exports for DirectWrite sideloading,
  stack-built `VirtualAlloc`/`LoadLibrary`/`GetProcAddress` resolution,
  and a 1.5 MB hex-encoded payload at 0x1be60 that decodes to a 752,640-
  byte Rust PE (sha256 b07817461d31373220bec0465bd35b66c866237ad848152ae
  99b0f70dbb7fdef) carrying its own AV-process detection list (MsMpEng,
  MpCmdRun, SgrmBroker, Bitdefender, Malwarebytes, Kaspersky, Trend
  Micro, ESET).
- **rdp-rat-core** (unpacked from the standard-UPX build `52cc75df`,
  6.5 MB, 86 crates): module inventory `rdp/{activation,dynvc,gfx,mcs,
  tpkt,x224}.rs`, `sspi/`, `credssp/{handshake,ts_request}.rs`,
  `dxgi_capture.rs`, `camera.rs`, `sound.rs`, `keytest.rs`,
  `makelog/invdump/{chrome,gecko,crypto,steam,processes,users,max}.rs`,
  `filemanager.rs`, `elevate.rs`, `install.rs`/`uninstall.rs`,
  `proxy.rs`, `tunnel.rs`, `taskmanager.rs`, `sessions.rs`, `net/`,
  `ws.rs`; crates nokhwa (webcam), cpal (audio), quinn/h3 (HTTP/3),
  tokio-tungstenite (WS), rusqlite (browser DBs), regex; DoH via
  1.1.1.1/8.8.8.8/dns.google; the custom `X-HWIDX-Offset` header and
  the `salqqkb` constant; process-blocking against `taskhostw.exe`,
  `taskhost.exe`, `audiodg.exe`, `spoolsv.exe`, `taskmgr.exe`;
  `Telegram Desktop` session theft; SeDebugPrivilege. No static C2:
  connection parameters are fed by the parent loader over the named
  pipe (`rdp_child/src/pipe/transport.rs`).
- **operator-console** (`dfa0d42e`, 70 crates incl. eframe/egui/winit):
  `struct AgentInfo` (hostname, os, user, cpu, ram, ip, last_seen,
  online, ...), agent poller over `ws://` + `/api/agents`, remote
  control event vocabulary (wdown/wup/lclick/rclick/dragstart/dragmove
  + `{DOWN}{LEFT}{RIGHT}...` key names), `wu_svc` agent service name,
  status strings "no agents online (C2 unreachable or all agents
  rejected)"; TLS intentionally not compiled in.

## 4. YARA suite

`rules/rustystealer_suite.yar` (115 rule files total in the repo):

- `RustyStealer_Kit_ID` (weight 3): 16 component-unique anchors, any one
  of which is family-decisive - the gate secret `/Q1fc8a9OCb7AsC6f/`, the
  `@@TDBOOT@@` builder marker, the default gate token, the agent mutex,
  the operator AES-key prefix, the payload-resource id string, the
  loadpe/bundle modules, the GitHub owner and the URL-template artifact,
  the rdp_child module paths, the invdump tree, the `X-HWIDX-Offset`
  header, the LLM tool name, and the two IOC-grade C2 addresses.
- `RustyStealer_Kit_Support` (weight 1): lineage-shared constants and
  weak names (persistence task name, `td-enc-v1`, core modules, the
  console build path, the Groq endpoint, the fake export, the hex-MZ
  signature, the screenshot artifact, `ChainingModeGCM`, ...); requires
  3 of them; never scores alone.

Detection scope, honestly stated: the suite fires on 8/10 kit samples as
shipped. The two UPX delivery forms expose their anchors only after
unpacking - the standard-UPX build is handled by pipeline stage 4 (the
unpacked core fires both rules, verified), while the x86 build carries a
stripped UPX trailer (`upx -d` refuses it) and is documented as a
limitation. Cross-family QA: the negatives (mysticstealer, oksistealer,
raccoonstealerv2 builds) do not fire; the compiled extractor binaries are
clean against the suite (anchors are stored XOR-hex-encoded in the
extractor source for exactly this reason - repo FP-matrix standard).

## 5. Extractor

`toolsrc/rustystealerextractor` ships as `extractors/RustyStealer` and
`extractors/RustyStealer.exe` (110 extractor binaries total in the repo).
Standalone Go, stdlib-only, implements the full EXTRACTOR_SPEC contract
(`KSEXTRACT:JSONFILE:` + `RustyStealer_extractor_output.json`).

Pipeline: minimal PE reader (sections, overlay, UPX + tamper flags) →
Rust &str slot-table rebuild (the general config primitive) → per-component
finders (dropper / TD agent / panel RAT / shell agent / GitHub agent /
crypter / memory loader / RDP core / console / UPX form) → IOC emission
with file offsets. Special decoders: the `@@TDBOOT@@` fixed-width slot,
the gate-path regex over the secret segment, the base64 AES key cluster
location, the u16-port-slot recovery for the shell agent, the XOR-0xA7
crypter string layer, and the hex-payload carving (with nested AV-marker
inventory and payload sha256). Every anchor literal the extractor matches
on is stored hex+XOR encoded in the source so the compiled binaries stay
invisible to the suite (verified).

## 6. IOCs (recovered statically from this corpus)

| Kind | Value | Component |
|---|---|---|
| C2 pool | `https://td-pool-01.f1push-eino.workers.dev/pool` | td-pool-agent |
| Gate secret | `/Q1fc8a9OCb7AsC6f/` (poolGate, wsGate, httpsGate, wsTunnel) | td-pool-agent |
| Gate token | `ChangeMe_GateToken_9f3K` (default; `TD_TOKEN` overrides) | td-pool-agent |
| C2 | `209.222.251.44:443` (`/reg`, `/tasks/`, `/results/`) | panel-rat |
| AES-256 key (b64) | `b9mspwefOV2NSHH8+NzBZbhnddgeYCJRnQtPZpQMHUg=` | panel-rat |
| C2 | `152.53.103.59:8443` | shell-agent |
| TG bot tokens | `8921764342:AAEIvibL4eyC-owKHmNm-22NWmIOooFdaSM`, `9258249569:AAFyhg3gtpaSXFKn67NLlOoJR6Ca5ggtTZE` | llm-telegram-dropper |
| Groq API key | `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` | llm-telegram-dropper |
| GitHub C2 repo | `archii-thakur22/ferangiiA` (contents API) | github-c2-agent |
| GitHub PAT | `ghp_…mZi5` (40 chars; token sha256 `f78f6af4aa81198ecd68f21bc5f2910cabc5c6a491034c9feac2da7f6d41600a`; full value only in the extractor JSON artifact) | github-c2-agent |
| Payload resource | RCDATA type `UBKQR` id `46654` (AES-GCM) | pack-crypt-loader |
| Embedded payload | 752,640-byte PE, sha256 `b07817461d31373220bec0465bd35b66c866237ad848152ae99b0f70dbb7fdef` | memory-loader-dll |
| Code-signing cert | Sectigo EV, subject "Fishing Mapp Oy" (Keski-Suomi, FI), serial seg. 2992708-8, valid 2026-11-12→2027-11-12 | panel-rat |
| Persistence | schtasks `WinNetCacheSvc` (per 10 min), Run key, `BootOnStart` | td-pool-agent |
| Mutex | `Global\TdAgentSingleInstance` | td-pool-agent |
| Service name | `wu_svc` | operator-console |
| Masquerade | `C:\Windows\System32\{svchost,conhost,notepad,dllhost}.exe` | td-pool-agent |

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the `upx-delivery-form` finding was
advisory-shaped but flipped `identified:true`, so ANY UPX-packed PE
(including the three stock upx.exe copies shipped inside other kits)
identified as RustyStealer - 11 corpus FPs. The finding is now advisory
only (`Advisory: true`, excluded from the identification loop); the real
delivery-form samples still identify post-unpack via the core anchors,
exactly as this record documents.

`work/validations/rusty-stealer.json`:

- Positives 10/10 - every kit component identified with its expected role
  (the UPX builds report the delivery-form component; the RDP core was
  validated on the unpacked image, which is how the pipeline feeds it
  post-stage-4).
- Negatives 5/5 clean - mysticstealer (x2), oksistealer, raccoonstealerv2
  (x2) builds: exit 0, `identified:false`, no components.
- YARA: identification fires on 8/10 as shipped (the two UPX forms as
  documented above, unpacked core fires both rules); support rule fires on
  4; zero fires on the negatives and on the compiled extractor binaries.

## 8. Limitations

- The AES-GCM payload blobs (pack-crypt RCDATA + 8 MB overlay; the
  tampered-UPX build's seven RCDATA entries) are not decrypted - the key
  is derived inside the loader's code path and never appears as a static
  blob.
- The tampered-UPX x86 build keeps its trailer stripped; unpacking needs
  manual trailer reconstruction, so only the wrapper layer is analyzed.
- The RDP RAT core has no static C2 - parameters arrive from the parent
  loader over its named pipe; pairing a core sample with its loader is
  required to attribute the C2.
- The panel-rat build's `209.222.251.44` was confirmed only as a static
  &str slot; no traffic was ever generated (static-only project policy).
