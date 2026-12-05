# VUL.SCAN.O [V.S.O]

<p align="center">
  <img src="static/logo-icon-animated.svg" alt="Home" width="128">
</p>

<p align="center">
  <code>&lt;&nbsp;VUL&nbsp;&bull;&nbsp;<b>S</b>CAN&nbsp;&bull;&nbsp;O&nbsp;/&gt; </code>
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.165-009688?logo=fastapi&logoColor=white">
  <img alt="Supabase local" src="https://img.shields.io/badge/Supabase-local%20Docker-3FCF8E?logo=supabase&logoColor=white">
  <img alt="License Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-D22128?logo=apache&logoColor=white">
</p>

<p align="center">
  <a href="#ai-usage--eu-ai-act-regulation-20241689"><img alt="EU AI Act minimal risk" src="https://img.shields.io/badge/EU%20AI%20Act-minimal%2Flimited%20risk-06b6d4"></a>
  <a href="#transparency--human-oversight-art-50--good-practice"><img alt="AI transparency" src="https://img.shields.io/badge/AI%20output-labeled%20%E2%9A%A0%20AI--GENERATED-6366f1"></a>
  <a href="#model-providers-and-data-flow"><img alt="Local LLM" src="https://img.shields.io/badge/LLM-Ollama%20local%20%C2%B7%20Claude%20optional-8b5cf6"></a>
  <a href="#model-providers-and-data-flow"><img alt="No personal data in prompts" src="https://img.shields.io/badge/prompts-no%20personal%20data-10b981"></a>
</p>

Web app for **authorized audits**: manages an asset inventory, identifies vulnerable software from a **free-text description** (even without an explicit CVE), runs network scans, enriches results with CVE data, and produces AI-driven security posture analysis.

Backend **FastAPI** · Frontend **HTML + Tailwind** (CDN) · real-time results via **Server-Sent Events** · persistence on **local Supabase (Docker)**.




> ⚠️ **Responsible use.** Only run scans or logins against assets you own or are explicitly authorized to test. Scanning third-party systems without permission is illegal.

📖 **User manual** — a bilingual (EN/IT) guide with one chapter per page, the role matrix, the API reference and the formulas: `static/manuale_uso/index.html`, served by the running app at `/static/manuale_uso/index.html`. The book icon in the top bar, next to the search trigger, opens it in a new tab in the language and theme you are currently browsing in.

![Home](static/screens/home5.png)
![Home](static/screens/home6.png)
![Home](static/screens/home7.png)
![Home](static/screens/home8.png)

---

## Who it's for

The product is built around a small number of **people**, each of whom maps to
exactly one of the [six RBAC roles](#roles). Roles describe **capabilities, not
job titles**: several personas legitimately share one role, and that is
deliberate — three near-identical roles would only drift apart over time.

| Persona | Role | What they come here to do | Where they live |
|---|---|---|---|
| **CISO / CSO** | `auditor` | Read the posture number and its trend, then pull the signed evidence when someone asks for proof. Never changes state. | `/`, `/risk`, `/audit` |
| **Compliance officer, external auditor** | `auditor` | Answer *"how many criticals were open on 31 March, and prove it"*: point-in-time evidence, hash-chain verification, NIS2 art. 21(2) and OWASP mapping. | `/audit`, `/api/findings/as-of` |
| **Vulnerability management lead, security manager** | `manager` | Prioritise with EPSS/KEV plus asset business context, own the SLAs, hand work out by assigning visibility cones, open tickets. | `/risk`, `/findings`, `/assets` |
| **Security / vulnerability analyst** | `editor` | The daily operator: triage findings, run scans, import Trivy/Grype/Nuclei/Semgrep reports, apply the multi-source fix plan. Sees only their assigned assets. | `/findings`, `/intel`, `/` |
| **DevSecOps / AppSec engineer** | `editor` | Export CycloneDX 1.5 / SPDX 2.3 for the pipeline, import SAST and secret-scanning output, push findings to GitHub Issues or Jira. | `/sbom`, `/findings` |
| **Pentester, authorized external tester** | `editor` or `manager` | The active side: network scans, free-text software identification without a CVE, OSINT enrichment — strictly on assets they are authorized to test. | `/intel`, `/`, `/assets` |
| **Platform / IT administrator** | `admin` | Installs and keeps it running: accounts and groups, SMTP, AI provider, ticketing credentials, the Supabase stack. Does no security work. | `/admin`, `/settings` |
| **System or asset owner, department head** | `stakeholder` | Non-security: sees the patch status of *their own* hosts and what to do about it — read-only, and only inside their cone. | `/`, `/findings`, `/risk` |
| **Board observer, executive stakeholder** | `viewer` | Fleet-wide numbers, read-only, no audit ledger (it names people). | `/`, `/risk` |
| **MSSP / consultancy** | `admin` + groups | One instance, several clients kept apart by `asset_assignments`; the signed evidence report is the deliverable. | `/admin`, `/audit` |

**Who it is *not* for.** There is no SOC L1 / incident responder persona: the
product has no alerting, no webhooks, no SIEM integration and no real-time
detection. It is an **ASPM / vulnerability management** tool — it tells you what
is exposed and whether it got better since last month, not that something is
happening right now.

> **One thing worth staffing explicitly.** The contextual risk score in
> [`risk.py`](risk.py) is driven by `environment`, `internet_facing` and
> `criticality` on each asset. Nobody owns those fields by default. Left at
> `criticality = 3`, contextual prioritisation degrades to plain CVSS ordering
> — decide early who fills them in (usually the manager, with input from the
> stakeholder who owns the system).

---

## Minimum requirements

### Operating system

| | Supported |
|---|---|
| **OS** | Linux x86_64 or arm64 (Debian/Ubuntu, Fedora/RHEL, Alpine, Arch, openSUSE — any distro with `apt`/`dnf`/`yum`/`apk`/`pacman`/`zypper`) |
| **Also works** | Windows via **WSL2** (with Docker), Proxmox **VM** (LXC containers need `nesting=1,keyctl=1` for Docker) |
| **Not supported** | Native Windows/macOS (the stack relies on Linux Docker, `systemd`/init and `/dev/kvm`) |

### Hardware

| Profile | CPU | RAM | Disk |
|---|---|---|---|
| **Minimum** (app + Supabase, remote AI via Claude API) | 2 cores x86_64/arm64 | 4 GB | 10 GB free |
| **Recommended** (local AI with Ollama `qwen2.5:7b`) | 4 cores | 12 GB (~6 GB used by the 7B model) | 20 GB free (model ~4.7 GB) |
| **+ Windows test VM** (`dockurr/windows`) | 4+ cores **with VT-x/AMD-V enabled in BIOS** + KVM module loaded (`/dev/kvm`) | +4 GB dedicated to the VM | +40 GB (Windows 11 image + storage) |

Rules of thumb: each extra Ollama model adds its own size on disk (4–5 GB for 7B-class models); the Linux test container is negligible (~500 MB).

### Software (auto-installed by `start.sh` when missing)

- **Python 3.11+** with `venv`. Ubuntu 22.04 ships 3.10: `sudo apt install python3.11 python3.11-venv` and start with `PYTHON=python3.11 ./start.sh` (the variable picks the interpreter for `.venv`). The optional analysis add-on (`vfa-agent`) needs **Python 3.12+**.
- **Docker** + `docker compose` v2 plugin (local Supabase stack)
- **Go ≥ 1.21** (one-time `encdec` build)
- `curl`, `git`
- **Ollama** — only if you choose the local AI provider in the wizard

### Network & client

- Internet access at install time (packages, Docker images, Go/Ollama downloads) and at runtime for OSV/CVE feeds, OSINT search and GitHub update checks; runtime AI is fully offline with the local Ollama provider
- Free local ports: **8000** (app), **8001** (Supabase REST), **3001** (Studio GUI) — plus **2222/3389/8006** if you create the Windows test VM
- A modern browser with **WebGL** enabled (the 3D CVE impact graph requires it)

---

## Installation

Requires: **Python 3.11+**, `pip`, `venv`, `curl`, `git`, **Docker** (with the `docker compose` v2 plugin), **Go ≥ 1.21** (to build `encdec`).
On Debian/Ubuntu: `sudo apt install python3-pip python3-venv curl git golang docker-compose-plugin`

**Missing dependencies are installed automatically.** At every launch `start.sh` runs a preflight on `python3`/`venv`/`curl`/`git` and, before using them, checks Go (≥ 1.21), Docker (binary + running daemon) and the `docker compose` v2 plugin: anything missing is installed via `apt` (sudo prompt) — if `apt` is unavailable or the install fails, the script aborts with manual instructions.

> **Go tarball fallback.** If the package manager doesn't provide Go ≥ 1.21 (e.g. Debian 12), `start.sh` downloads the latest official release from `go.dev` and installs it to `/usr/local/go`. The script exports `PATH=/usr/local/go/bin:$PATH` **only for its own session**: to use that Go in your shell too, add the same line to `~/.bashrc` (prepend, not append, or a `go` from apt in `/usr/bin` will take precedence). Do **not** set `GOROOT` manually — each Go binary auto-detects its own. Not needed on Ubuntu 24.04, whose `golang` package (1.22) already satisfies the requirement. **Ollama and the default LLM** do not need to be pre-installed either. In the wizard, choosing the local provider asks **whether to install Ollama** (official `ollama.com` script) and **which model to use**: `qwen2.5:7b` (default), `llama3.1:8b`, `mistral:7b` or any custom name. The choice is saved in `config.json` (`ai.ollama_autoinstall`, `ai.ollama_model`). Then at **every launch**, if the provider is Ollama with a local URL, the script installs Ollama if missing (unless the user opted out in the wizard), starts the server if needed, pulls the configured model if absent and verifies via `/api/tags` that it is actually available.

### First run (interactive wizard)

```bash
git clone <repo>
cd vul.scan.o
chmod +x start.sh stop.sh
./start.sh
```

As an alternative to `clone`, you can always download the artifact for a **tag/release** as a `.zip` package (repo *Tags* page → *Download ZIP*, or `<repo>/archive/refs/tags/<tag>.zip`): extract it and continue from `cd vul.scan.o` onward.

To update an existing installation, see [Application updates](#application-updates) (`./start.sh update` → option 4).

---

## `start.sh` — startup and configuration

The script is the single entry point. It handles, in sequence: password encryption, AI/search configuration, Docker test machine, virtualenv, Supabase and the FastAPI server.

### Execution phases 

```
start.sh
 │
 ├─ 0) Preflight         ──► python3 / venv / curl / git: auto-install via apt if missing
 │
 ├─ 1) encdec setup      ──► first run: asks for a secret prefix → patches source → compiles binary (Go ≥ 1.21 verified)
 │                            later runs: binary already present, no interaction
 │
 ├─ 2) Wizard / Update
 │     ├─ AI provider    ──► Local Ollama  |  Claude API
 │     ├─ Search engine  ──► DuckDuckGo    |  Serper
 │     └─ Docker test    ──► creates a vulnerable Linux machine (optional)
 │
 ├─ 2b) AI precheck      ──► provider ollama: install ollama + pull default LLM (qwen2.5:7b) if missing
 ├─ 3) Virtualenv        ──► creates .venv, installs requirements.txt
 ├─ 4) Supabase          ──► starts Docker stack (skippable with --no-supabase)
 └─ 5) FastAPI           ──► exec uvicorn app:app --host 127.0.0.1 --port $PORT
```

### Startup modes

```bash
./start.sh                        # normal startup (port 8000)
PORT=9000 ./start.sh              # custom port
./start.sh --no-supabase          # skip Supabase
./start.sh update                 # config-edit menu
./start.sh update --no-supabase   # edit config without Supabase
```

### First-run wizard

On first run (no `config.json`) the wizard asks for:

1. **encdec secret prefix** — entered once; compiled into the binary (see the Password Encryption section)
2. **AI model**:
   - `Local` → Ollama: asks whether to install it if missing, model menu (`qwen2.5:7b` default, `llama3.1:8b`, `mistral:7b`, or custom), then starts the server, runs `ollama pull`, verifies the model via `/api/tags`
   - `Remote` → Claude API (requires API key)
3. **OSINT search engine**:
   - `DuckDuckGo` — free, no API key
   - `Serper` — Google results, requires API key
4. **Docker Linux test machine** — optional (see dedicated section)

### Application updates

The app compares the installed version (the one shown bottom-left in the
sidebar) with the latest **published GitHub release**:

- **Releases, not tags.** A tag can exist without a release — work that is
  tagged but not published — and offering it as an update sends people to a
  version nobody released. Only published, non-draft releases count. The
  `/releases/latest` endpoint is deliberately *not* used: it excludes
  pre-releases, and up to v1.0.78 this project published only `-beta` ones,
  so it would have answered 404 and hidden every update. Since v1.0.79
  releases are stable; the list is kept so a pre-release is still offered
  (and labelled) when it is the newest one.
- **The comparison is numeric.** Two versions being different does not mean the
  remote one is newer: a development checkout can sit *ahead* of the latest
  release, and a string comparison used to present that as an update — i.e. a
  downgrade. If the local version cannot be parsed at all, nothing is claimed.
- **Which version am I running?** The git tag when a `.git` checkout exists;
  otherwise `.vfa_version`, written by `start.sh` whenever it applies a release
  tarball. Only when neither is available does the version read `dev`, and in
  that case no update banner is shown — an installation that cannot know its
  own version must not be told it is out of date forever.
- **The version shown is the release, not the newest tag.** `git describe`
  returns the newest tag whether or not it was ever published, so the sidebar
  used to display a version that does not exist as a release. The check now
  resolves the **published release the build comes from** (`git describe`
  restricted to released tags) and returns it as `display_version`, with
  `commits_ahead` when the build is past it:

  | Situation | Sidebar shows |
  |---|---|
  | build is exactly a published release | `v1.0.60-beta` |
  | build is 1 commit past it | `v1.0.60-beta +1` <kbd>UNRELEASED</kbd> |
  | GitHub unreachable | the local tag, unchanged, with no claim either way |

  The exact build (`current`, e.g. `v1.0.61-beta`) stays in the chip's tooltip —
  it is what you need to reproduce a bug — while the visible number is one you
  can actually download from the releases page. The login page has no session to
  query the endpoint with, so it labels its value `build` explicitly.

- **In the UI** — a discreet, dismissible banner appears at the bottom-left of
  every page when a newer release exists ("New version vX available — update
  with ./start.sh update"), linking straight to that release and flagging it as
  a pre-release when it is one. The check runs server-side
  (`GET /api/version/check`) and is cached for 6 hours; dismissing the banner
  hides it until the *next* version. Repo overridable with the
  `VFA_GITHUB_REPO` env var.
- **From the CLI** — `./start.sh update` → "Controlla aggiornamenti
  applicazione (GitHub)": compares the installed version with the latest
  published release and, on confirmation, downloads the sources:
  - with a `.git` checkout: `git fetch --tags` + `git checkout <tag>`
    (aborts if there are uncommitted local changes);
  - without git: downloads the release tarball and applies it with `rsync`,
    **preserving runtime files** (`config.json`, `.venv/`, `.encdec/`,
    `.vfa_auth_secret`, Supabase data, logs).

  Then relaunch with `./start.sh`: dependencies and DB schema are realigned
  automatically at startup.

#### How to update, step by step

```bash
# 1. Stop the app (FastAPI + Supabase stack)
./stop.sh

# 2. Open the update menu and pick option 4
./start.sh update
#    Cosa vuoi modificare?
#      ...
#      4) Controlla aggiornamenti applicazione (GitHub)
#    -> shows local vs latest version, asks "Scaricare e installare ora? [s]"

# 3. Relaunch: venv dependencies and the DB schema are realigned automatically
./start.sh
```

Notes:

- **What is never touched by an update**: `config.json` (wizard config and API
  keys), `.venv/`, the `encdec` binary with your compiled secret
  (`.encdec/`), the session-token secret (`.vfa_auth_secret`), the Supabase
  data volume (scan history, users, findings) and the log files.
- **Git checkout with local edits**: the updater refuses to run if
  `git diff` is dirty — commit or stash your changes first, then retry.
- **Rollback (git installs)**: every release is a tag, so
  `git checkout <previous-tag>` followed by `./start.sh` brings you back.
- **`.vfa_version`** records which release a tarball install is running. It
  describes *that copy*, not the repository, so it is git-ignored; delete it and
  a non-git install goes back to reporting `dev`.
- Users are notified in the web UI too: a dismissible banner at the
  bottom-left appears on every page when a newer release exists.

### `update` menu

```bash
./start.sh update
```

Shows the current configuration and lets you:

| Option | Action |
|---|---|
| 1 | Change AI provider (Ollama ↔ Claude) |
| 2 | Change search engine (DuckDuckGo ↔ Serper) |
| 3 | Create/start Docker Linux test machine |
| 4 | Check for application updates on GitHub (and download them) |
| 5 | Save and exit (config only, doesn't launch the app) |
| 6 | Save and launch the app |

---

## `stop.sh` — full shutdown

```bash
./stop.sh
```

Runs in sequence:

1. **Shuts down the Supabase stack** (`docker compose down`) — data persists in `supabase/volumes/db/data`
2. **Removes the test container** `vuln-test-linux-1` if present (`docker rm -f`)

The FastAPI server stops separately with `Ctrl+C` in the terminal running `start.sh`.

---

## Asset password encryption (`encdec`)

Asset passwords are encrypted at rest via the [encdec](https://github.com/daniloritarossi/encdec) binary.

### How it works

| Phase | Detail |
|---|---|
| **First build** | `start.sh` asks for a secret prefix (with confirmation), patches `defaultSecretKeyPrefix` in `lib/lib.go` and builds the binary at `.encdec/encdec` |
| **Later runs** | Binary already present → no interaction, no password prompt |
| **Secret** | Compiled into the binary; never on disk or in environment variables |
| **Algorithm** | Machine-bound AES-GCM with an application prefix (`ENC`/`DEC`) |
| **Format in `assets` table** | `ENC:<hex-ciphertext>` |

### Encrypt/decrypt flow

```
UI enters password      →  POST /api/assets
                            └─ crypto.encrypt_password()
                               └─ encdec ENC <plain>  →  ENC:<hex>  →  Supabase table 'assets'

Asset SSH login         →  scanner._scan_auth_real()
                            └─ crypto.decrypt_password(ENC:<hex>)
                               └─ encdec DEC <hex>  →  plaintext password  →  paramiko
```

### `crypto.py` module

| Function | Behavior |
|---|---|
| `encrypt_password(plain)` | Calls `encdec ENC`, prefixes with `ENC:`, returns the encrypted string |
| `decrypt_password(stored)` | String without `ENC:` → returned unchanged (backward compat.); `ENC:` string → calls `encdec DEC` |
| `is_encrypted(val)` | `True` if the string starts with `ENC:` |

> If the password isn't encrypted (plaintext), the app flags it with an orange **NOT ENCRYPTED** badge on the Asset Inventory page and rejects SSH login during the health check.

---

## Test machines (Docker)

The wizard (first run or `./start.sh update` → option 3) asks **which** test machine to create:

```
Which test machine do you want to create?
  1) Linux   — Ubuntu 20.04 + SSH + Python 3.6 (outdated)
  2) Windows — Win 11 (KVM) + Notepad++ 7.8.1 + PuTTY 0.70 (vulnerable)
  3) None    — skip
```

Both use `admin` / `admin` credentials and, once setup finishes, offer the same "Add to asset inventory?" submenu (encrypted / plaintext / No). The asset is inserted into the Supabase `assets` table via PostgREST.

### Linux — specs

| Parameter | Value |
|---|---|
| Base image | `ubuntu:20.04` |
| Python | 3.6 (via the `deadsnakes` PPA — intentionally outdated version) |
| SSH | `openssh-server`, `PasswordAuthentication yes`, `PermitRootLogin no` |
| User | `admin` / password `admin` (in the `sudo` group) |
| Container name | `vuln-test-linux-1` |
| Network | Docker bridge (`172.17.0.x`) |

Idempotent build: on every run the wizard rewrites the `Dockerfile`, rebuilds the `vuln-test-linux` image, and removes/recreates the `vuln-test-linux-1` container.

### Lifecycle

```bash
# Creation (via wizard)
./start.sh update   # → option 3

# Verification
ssh admin@172.17.0.2       # password: admin
python3.6 --version         # Python 3.6.x (outdated, via deadsnakes)

# Stop and removal
./stop.sh                   # removes the container automatically
```

### "Add to asset inventory?" submenu

After the container starts, the wizard asks whether to add it to the inventory, with three choices:

| Option | Behavior |
|---|---|
| 1 — encrypted credentials | Encrypts `admin` with `encdec` and saves `ENC:<hex>`. If the `encdec` binary is missing or encryption fails, it warns explicitly and falls back to plaintext |
| 2 — plaintext password | Saves `admin` in plaintext (no encryption attempted) |
| 3 — No | Doesn't modify the inventory |

The asset is inserted with `username=admin`, `os_type=linux`.

### Windows — specs

Windows doesn't run as a native container on a **Linux** Docker host: the native Windows images (`mcr.microsoft.com/windows/nanoserver`, `servercore`) only have Windows manifests — `docker pull` fails with `no matching manifest for linux/amd64` and they only run on a **Windows** Docker host. On top of that, `nanoserver` is headless (no `winget`, no GUI) → it can't host Notepad++/PuTTY.

That's why the wizard uses **[`dockurr/windows`](https://github.com/dockur/windows)**, which boots a real Windows 11 VM via **QEMU/KVM** inside a Linux container. **Requires `/dev/kvm`**. If `/dev/kvm` is missing the wizard **won't proceed** and prints a matching guide (see below). The BIOS guide appears **only** in that case: when KVM is already active it's not shown.

#### Prerequisite: hardware virtualization (KVM)

Any local Windows VM — **dockurr/KVM, VirtualBox, VMware, Hyper-V** — requires hardware virtualization **VT-x (Intel) / AMD-V "SVM" (AMD)**. Without it, a 64-bit Windows guest won't boot. It's the same prerequisite for every local solution; the only exception is software emulation via QEMU-TCG (see alternatives).

Check and enable it:

```bash
ls -l /dev/kvm            # if it exists, KVM is already active: no action needed
lscpu | grep -i virtual   # shows "AMD-V" or "VT-x" if the CPU exposes it
sudo modprobe kvm_amd     # loads the module (Intel: kvm_intel)
```

| Symptom | Cause | Action |
|---|---|---|
| `/dev/kvm` present | KVM active | None — the wizard proceeds |
| No `svm`/`vmx` flag in `/proc/cpuinfo` | Virtualization **disabled** in BIOS | Enable it in BIOS (below) |
| Flag present but `modprobe` → `Operation not supported` | SVM/VT-x **locked** in BIOS (flag visible, feature locked) | Enable it in BIOS (below) |
| `modprobe` succeeds but `/dev/kvm` disappears after reboot | Module not persistent | `echo kvm_amd \| sudo tee /etc/modules-load.d/kvm.conf` |

**Enabling virtualization in BIOS/UEFI** (e.g. Lenovo Yoga Slim 7, AMD):

1. **Full** reboot (not suspend).
2. On power-on press **F2** (or **Fn+F2**); alternatively the **Novo** button/hole → *BIOS Setup*.
3. **Configuration** (or *Advanced*).
4. **SVM Mode** (aka *AMD-V* / *Virtualization* / *VT-x*) → **Enabled**.
5. **F10** → *Save and Exit* → confirm.

After reboot, finish and persist:

```bash
sudo modprobe kvm_amd                                  # (Intel: kvm_intel)
echo "kvm_amd" | sudo tee /etc/modules-load.d/kvm.conf # persists across reboots
sudo usermod -aG kvm "$USER"                           # then logout/login
ls -l /dev/kvm                                          # crw-rw---- root kvm
```

**No-BIOS alternatives** (if you can't/don't want to touch firmware):

- **Software emulation (QEMU-TCG):** in `docker-test-machine-windows/compose.yml` add `KVM: "N"` under `environment`. Works without `/dev/kvm` but is **very slow** (Windows installation = hours).
- **External Windows host:** a cloud VM (e.g. **AWS Free Tier**, Windows Server `t3.micro`, 750 h/month for 12 months) or a Windows PC on your LAN. Enable OpenSSH + install Notepad++/PuTTY and add the IP to the asset inventory with `os_type = windows`. No local virtualization needed.

| Parameter | Value |
|---|---|
| Image | `dockurr/windows` (Windows 11 VM via KVM) |
| Vulnerable software | **Notepad++ 7.8.1**, **PuTTY 0.70** (installed on first boot from `oem/install.bat`) |
| Scan access | **OpenSSH** with default PowerShell shell (guest port 22) |
| User | `admin` / password `admin` |
| Host ports | `3389` RDP · `2222`→22 SSH · `8006` dockurr install viewer |
| Container name | `vuln-test-windows-1` |
| Generated files | `docker-test-machine-windows/compose.yml`, `docker-test-machine-windows/oem/install.bat` |

```bash
# Creation (via wizard) — the first Windows install takes minutes
./start.sh update   # → option 3 → 2 (Windows)

# Installation progress
http://localhost:8006        # dockurr viewer

# Stop and removal (including the Windows container)
./stop.sh
```

> ⚠️ Authenticated Windows scanning only works **once installation is complete** (OpenSSH active + Notepad++/PuTTY installed). The installer URLs in `oem/install.bat` point to deliberately outdated, vulnerable versions.

#### Waiting for the image download

On first run dockurr **downloads the Windows 11 ISO from Microsoft's servers** (several GB): depending on your connection this can take **tens of minutes**. Until the download and subsequent installation finish, **the VM isn't reachable** and `ssh ...` returns `Connection refused`. You need to **wait** until the image is downloaded and installed before scanning.

Check download/install status:

```bash
docker logs -f vuln-test-windows-1
```

The log phases proceed like this:

```
Downloading Windows 11...        ← ISO download (shows % and ETA, e.g. "13%  44m16s")
Extracting / Installing...       ← installation
Booting Windows...               ← first boot
oem/install.bat                  ← OpenSSH + Notepad++ 7.8.1 + PuTTY 0.70
```

Alternatively, the **web viewer** shows graphical progress:

```
http://localhost:8006
```

Once the log reaches the `oem/install.bat` run (OpenSSH active), the asset becomes scannable:

```bash
ssh admin@localhost -p 2222 "winget list"   # password: admin — should list Notepad++/PuTTY
```

### Windows scan logic

When an asset has `os_type = windows`, the authenticated path (`scanner._scan_auth_real`) runs a software inventory over SSH with PowerShell instead of the Linux command (`dpkg`):

```powershell
# 1. Standard programs (Winget)
winget list

# 2. Deep registry: 32- and 64-bit software that winget misses
Get-ItemProperty `
  HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* , `
  HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* `
  | Select-Object DisplayName, DisplayVersion
```

The output (`DisplayName` / `DisplayVersion`) is matched against the target product's aliases (`notepad++` → `notepad++`/`npp`/`notepad plus plus`; `putty` → `putty`); the first `X.Y[.Z]` version on the matching line becomes the `detected_version`. Method reported in results: `auth-ssh-win`.

> These commands only run if `scanner.simulate_auth: false` in `config.json` (real SSH login). With `simulate_auth: true` (default) the outcome is simulated and deterministic, independent of the OS.

---

## Architecture

```
start.sh ──► encdec setup ──► wizard config.json ──► .venv + deps ──► Supabase ──► FastAPI
```

| File | Role |
|------|------|
| `app.py` | FastAPI server: page routing + REST API + SSE + SSH health check |
| `auth.py` | Authentication & RBAC: PBKDF2 password hashing, signed session cookies, role dependencies, visibility cones, one-time tokens, rotation policy |
| `mailer.py` | Transactional email (SMTP): account activation and password-reset links — never passwords |
| `crypto.py` | encdec wrapper: asset password encryption/decryption |
| `config.py` | Reads/writes `config.json`; embedded defaults |
| `osint.py` | Identifies product and version from free-text description |
| `scanner.py` | Asset scanning: TCP banner grabbing + SSH audit (with password decrypt) |
| `cve.py` | CVE lookup on OSV.dev + AI summary + remediation; orchestrates the fix-plan source cascade |
| `nvd.py` | NVD (NIST) source: CPE resolution + version-range matching for software OSV does not index |
| `msrc.py` | Microsoft MSRC source: monthly CVRF index → fixed builds and KB numbers for Microsoft products |
| `posture.py` | Per-asset SCA: package inventory + OSV |
| `ingest.py` | Ingests external scanner reports (Trivy, Grype, Nuclei, Semgrep, Gitleaks, Trufflehog) |
| `findings.py` | Finding lifecycle: fingerprint dedup, workflow states, SLA |
| `localscan.py` | Optional local scanner wrappers: gitleaks (secrets), trivy image (vuln+secret) |
| `compliance.py` | Compliance tagging: CWE → OWASP Top 10 2021 / NIS2 art. 21(2) |
| `ticketing.py` | Remediation tickets from findings: GitHub Issues / Jira Cloud |
| `assets.py` | Asset inventory CRUD on Supabase (`assets` table) |
| `db.py` | Supabase persistence (best-effort) |
| `config.json` | Runtime configuration (generated by the wizard) |
| `docker-test-machine/Dockerfile` | Vulnerable Linux image for testing |

---

## Features

### 1 · Product identification (OSINT)

Given a free-text description (`"Buffer overflow affecting OpenSSH 8.4"`):

1. **Local extraction** — regex + `KNOWN_PRODUCTS` dictionary; zero network dependencies.
2. **Web fallback** — query against the configured search engine (DuckDuckGo or Serper) + text matching.

Output: `TargetInfo` with `product`, `version`, `aliases`, `source`, `candidates`.

### 2 · Asset scanning (real-time SSE)

For each asset in the inventory:

| Mode | What it does |
|----------|---------|
| **No-auth** | Real TCP banner grabbing on the product's ports |
| **Simulated auth** (default) | Deterministic response for demos and offline testing |
| **Real auth** | SSH login via `paramiko` with the password decrypted by `encdec`; only if `simulate_auth: false`. **Linux** (`dpkg`) or **Windows** (`winget` + Uninstall registry via PowerShell) inventory depending on `os_type` |

Results reach the UI **one asset at a time** via Server-Sent Events.

**Deep Probe** (checkbox in the dashboard → `&deep=true`): only on the unauthenticated path and only for the `python` product, when the version doesn't show up in the banner. Runs full HTTP GETs (headers + body) to infer the version; the result is marked with `method: "deep-probe"`.

### 3 · CVE lookup and AI summary

- **OSV.dev** — structured query (no API key)
- **NVD (NIST)** — CPE-matched fallback for software OSV does not index (see below)
- **Microsoft MSRC** — KB numbers for Microsoft products (see below)
- **AI summary** — Ollama or Claude API
- **Remediation** — AI-generated suggestions
- **Triage report** — consolidated report (language: `it` / `en`)

#### Source cascade

No single database covers a mixed estate. OSV reasons in terms of **package
ecosystems** and has no `Windows` ecosystem, so a query for Notepad++ or PuTTY
answers `400 invalid ecosystem`. The fix-plan resolver therefore queries sources
in order, and **every result declares which one produced it** — a fix version
without a provenance is an assertion nobody can check.

| Source | Covers | Why it is in the chain |
|--------|--------|------------------------|
| **OSV.dev** | Package ecosystems: Debian, Ubuntu, PyPI, npm, Maven, crates.io… | Exact version-range matching, no API key. First choice wherever the package has an ecosystem. |
| **Microsoft MSRC** | Microsoft products only: Windows, Edge, Defender, Office… | The only source publishing **KB numbers**. On Windows the real remediation is "install KB5087538", not "reach build X" — so Microsoft products hit MSRC before NVD. |
| **NVD (NIST)** | Everything else, matched by CPE: Notepad++, PuTTY, 7-Zip, VLC, Wireshark… | Fills the gap OSV leaves on Windows desktop software. |

Routing: an ecosystem OSV knows goes to OSV; `Windows`/`macOS`/empty skips it
(the 400 is guaranteed) and goes to MSRC when the product is Microsoft,
otherwise NVD. A **transient** failure from a source is surfaced as-is and never
masked by falling through to the next one — an outage must not silently become
"no vulnerabilities".

The response carries `source`, `source_label` and `sources_tried`, plus
`kbs` (MSRC), `vendors` and `fix_after` (NVD), and `window` (the MSRC months
indexed). In the UI the source appears as a coloured chip beside the version, in
the resolver overlay, and as a `Fix_Source` column in the CSV/XLS export.

**Two design decisions worth knowing before quoting a number:**

- **NVD is queried with a wildcard vendor.** The same product lives under
  several vendor names — Notepad++ appears as `notepad-plus-plus`, `don_ho` and
  `notepad_plus_plus`, and the CVEs hang off only one of them. Pinning a vendor
  returns **zero on a product that has thirteen**: a false negative, which is the
  worst possible failure here. The vendors actually matched are reported back and
  shown in the chip tooltip.
- **MSRC is indexed over a monthly window** (`msrc.releases`, default 3). It is
  authoritative for *"which build do I need"*; it is partial for *"how many CVEs
  does this product have in total"*. The covered window travels with the result.

Configuration lives in Settings → **NVD** / **MSRC** (`nvd` and `msrc` sections
of `config.json`). The NVD API key is optional and free
([nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key)): it raises
the rate limit from 5 to 50 requests per 30 s. Without it the resolver is slower,
not broken. Responses and the MSRC index are cached in-process with a
configurable TTL (default 12 h).

**RAG pattern** (UI: `RAG · CVE INTELLIGENCE` panel): CVE IDs fetched live from OSV.dev are injected into the LLM prompt (retrieve → augment → generate), with an anti-hallucination constraint *"don't invent identifiers not listed"*. It's an architectural, API-based RAG, not embeddings/vector-store based.

### 4 · Security posture (SCA)

Per-asset SCA: package inventory → OSV.dev batch → aggregated score (critical / high / medium / low).

### 4-bis · SBOM (`/sbom`)

The SBOM page exposes the packages collected from the latest posture (SCA) run. Endpoint `GET /api/sbom` → rows `{asset_ip, package, version, ecosystem, cve_count}`. If no posture run exists yet, it returns `{"rows": []}`.

**Standard export** — `GET /api/sbom/export?format=cyclonedx|spdx` downloads the SBOM as **CycloneDX 1.5** or **SPDX 2.3** (JSON), with purl, CPE, licenses, hashes, dependency relationships and associated CVEs. Interoperable with Dependency-Track and any standard SBOM consumer.

### 4-ter · Unified findings (`/findings`)

Full ASPM finding lifecycle, from any source:

**External scanner ingestion** — `POST /api/findings/import` accepts the native JSON reports of:

| Tool | Format | Content |
|------|---------|-----------|
| **Trivy** | `trivy ... -f json` | package/image vulnerabilities + secrets in layers |
| **Grype** | `grype ... -o json` | package/image vulnerabilities |
| **Nuclei** | JSON export or JSONL | template-based host findings |
| **Semgrep** | `semgrep --json` | SAST code findings |
| **Gitleaks** | `gitleaks detect -f json` | hardcoded secrets in repo/directory |
| **Trufflehog** | `trufflehog ... --json` | secrets (CRITICAL if verified live) |

The format is auto-detected (`tool=auto`) or can be forced; the optional `asset_ip` attributes findings to an inventory asset. Upload is also available from the UI (IMPORT panel). Detected secret values are **never** persisted in the finding.

**Local scan** (`POST /api/findings/scan-local`, LOCAL SCAN panel) — if the binaries are installed on the server, runs the scanner and ingests its report:

| Type | Tool | Target |
|------|------|--------|
| `secrets` | gitleaks | local directory/repo |
| `image` | trivy (`--scanners vuln,secret`) | container image |

If the binary is missing, the endpoint returns 400 with installation instructions (no hard dependency).

**Compliance tagging** — every finding gets compliance references, computed at runtime: **CWE** (from report metadata), **OWASP Top 10 2021** (A01–A10, from the CWE map or source heuristics) and **NIS2** (minimum measures under art. 21(2) of EU directive 2022/2555). The `/findings` page aggregates open findings by OWASP entry and by NIS2 measure (bars).

**Ticketing** — `POST /api/findings/{id}/ticket` creates a remediation ticket on **GitHub Issues** or **Jira Cloud** (provider and credentials in Settings → TICKETING section) and stores the reference on the finding (TICKET column → link). Title, severity, asset, CVE, SLA and fingerprint go in the ticket body.

`POST /api/findings/tickets/refresh` (button **REFRESH TICKET STATUS**, writer roles) re-reads the state of every already-opened ticket the caller can see and stores it on the finding (`ticket_status`, `ticket_state`, `ticket_checked_at`). The state is moved by people in *their* tracker, so anything remembered here on its own would be a copy that ages in silence: it is read on demand rather than assumed. **Jira** answers the whole set in one `POST /rest/api/3/search/jql` call — the older `GET /rest/api/3/search` is gone, HTTP 410 — and **GitHub** costs one call per issue, which is the limit of that API. The row shows the provider's own label (`Done`, `In Progress`, `closed`) while the colour comes from the normalised category behind it (`todo` / `in_progress` / `done` / `unknown`), because a Jira workflow may name a status anything in any language. A GitHub issue closed as `not_planned` is reported closed but **not** done — closed is not the same as fixed. Scoped roles refresh only their own cone; audited as `finding.ticket_refresh`. **It updates the ticket, never the finding.** A ticket that turns `done` leaves its finding exactly where it was, still counted under OPEN in the KPIs — because "the ticket is closed" and "the vulnerability is fixed" are not the same statement: tickets get closed as *won't fix*, because a sprint ended, or by mistake, and a `not_planned` closure on GitHub is reported closed but explicitly not done. Closing a finding is a person's decision, taken in the STATUS column and recorded in the ledger with a name on it.

If a closed ticket does not close the finding, the finding needs somewhere for the work to
continue. The application **never reopens a ticket** on the tracker — it writes there once, at
creation, and the relationship is read-only from then on. Instead `POST /api/findings/{id}/ticket`
accepts `{"replace": true}` and opens a **second** ticket, but only where the current one can no
longer carry work: closed and completed while the finding is still open (typically a vulnerability
that came back in a later scan and was reopened automatically), closed **without a fix**
(`not_planned` on GitHub — a decision not to act, not a remediation), or opened on a tracker that is
no longer the configured one. It is refused while the current ticket is open or in progress (two
tickets on one vulnerability is duplicated work discovered downstream), when the finding is already
`fixed`/`accepted`, and when the ticket state has never been read from the tracker — opening one
blind could place it alongside a ticket that is still alive. The rule lives in
`app.ticket_replacement()` and is enforced server-side; `/api/findings` returns
`ticket_replaceable` per row so the UI offers only what the endpoint would accept.

The previous reference is **archived, not overwritten**: it moves into `ticket_history` (jsonb) with
its reason and date, and is exported in the `ticket_previous` column. The `n previous` chip in the ticket cell opens the **full history**: a timeline of every ticket the finding has had, each superseded by the one below it, with its state, the reason and the dates — the current ticket is the last entry rather than a separate thing, and every reference links straight to the tracker. `ticket_opened_at` records when the current ticket was raised; entries predating that column show *date not recorded* rather than a blank. A ticket closed as *won't fix*
records that somebody decided not to act, and when — overwriting it would erase exactly the fact an
audit asks about. Audited as `finding.ticket_create` carrying `replaces` and `reason`. Changing provider does not delete the tickets opened with the previous one, and those references are not queryable on the new tracker — `#42` means nothing to Jira, `SEC-101` nothing to GitHub. They are classified `foreign` (wrong tracker) as distinct from `unresolved` (right shape, not returned: deleted, moved, or out of the token's reach), reported separately rather than counted as checked, cost no provider call, and their rows are shown **frozen** — greyed, clock-stamped, the last state read and no longer updated.

`POST /api/findings/export` (button **EXPORT FOR AUDIT (XLSX)**, any authenticated role, own cone) returns the audit context for the spreadsheet the browser then writes. Three sheets, because a list of vulnerabilities on its own proves nothing: **Findings** (32 columns — fingerprint, severity plus a numeric rank so a spreadsheet sorts by real severity, every CVE/CWE/OWASP/NIS2 reference, reporting scanners, times seen and reopened, workflow state with note and timestamp, first/last observation, SLA with days left and breach flag, ticket ref/status/state/last read), **Export context** (who, when in UTC, which build, which visibility cone, rows exported out of rows in scope, *which filters were applied* — that is, what is absent from the file — and the verdict of the four hash chains at that instant, each re-checkable at its own endpoint), and **Legend** (what every column means, for a reader who has never opened the application). The row count in scope is computed server-side, not accepted from the client. Audited as `finding.export` with the count and the filters.

`POST /api/settings/ticketing/check` (button **CHECK CONNECTION**, admin only) walks the same chain read-only — settings complete → credentials accepted → repository/project reachable → issues can actually be created — and names the field at fault instead of returning a generic failure. It checks the values currently in the form, not the saved ones, so a wrong domain can be corrected without writing it to disk first. Audited as `settings.ticketing_check`; the token never appears in the response or in the ledger.

The Jira issue type is **configurable** (`jira_issue_type`, default `Task`) and resolved to its **id** through `createmeta` before creating. Resolving by name only works while that name exists globally; the issue types of a Jira Service Management project are defined *inside* the project (`scope: PROJECT`), so the id is the only unambiguous reference. This is what makes the same code work against Jira Software (`Task`, `Bug`, `Story`) and against JSM (`Email request`, `Service Request`, …) with no hardcoded assumption. When `createmeta` is not readable — some instances gate it behind a permission that does not block creation — the call falls back to the name rather than refusing to try.

<details>
<summary><b>Setting up GitHub Issues — step by step</b></summary>

1. **Repository** — <https://github.com/new>, or use one you already have. What goes in `github_repo` is `owner/repo`: the two segments after `github.com/` in the address bar. No `https://`, no `.git`.
2. **Issues must be on** — `https://github.com/OWNER/REPO/settings` → **General** → **Features** → tick **Issues**. On a repository created from a template it is sometimes off, and that stays invisible until a ticket fails.
3. **Token, fine-grained (recommended)** — [open the form already filled in](https://github.com/settings/personal-access-tokens/new?name=VUL.SCAN.O+ticketing&description=Creates+remediation+issues+from+findings&expires_in=90&issues=write): name, 90-day expiry and **Issues: Read and write** are pre-set, you only pick the repository under *Repository access*. Blank form: <https://github.com/settings/personal-access-tokens/new>
4. **Token, classic** (alternative) — <https://github.com/settings/tokens/new>, scope **`repo`** (or **`public_repo`** for a public repository).
5. **Copy it once.** GitHub shows the token only at creation. It goes in `github_token` and is read back masked.
6. **Write access.** The account owning the token must be able to write to the repository: a read-only collaborator gets a token that authenticates fine and still cannot open issues.
7. Press **CHECK CONNECTION** — it walks all of the above and tells you which step fails.

</details>

<details>
<summary><b>Setting up Jira — step by step (Software and Service Management)</b></summary>

Replace `SITE` with your Atlassian site and `KEY` with the project key throughout.

1. **Create the space** — `https://SITE.atlassian.net/jira/projects` → **Create**. Jira Cloud [renamed projects to *spaces*](https://community.atlassian.com/forums/Jira-articles/Jira-Spaces-have-landed/ba-p/3117620) from September 2025; the REST API still says `project`, which is why these settings do too. The template decides what you can create later: a **Jira Software** space (Scrum/Kanban) ships `Task`, `Bug`, `Story`; a **Jira Service Management** space has no `Task` at all — it has request types such as `Email request`.
2. **`jira_project_key`** — the short prefix of the issue numbers, `SEC` in `SEC-104`, not the space name.
   `https://SITE.atlassian.net/plugins/servlet/project-config/KEY/details`
3. **`jira_issue_type`** — the exact name, copied from
   `https://SITE.atlassian.net/plugins/servlet/project-config/KEY/issuetypes`
   That address is product-agnostic: Jira 302s it to the right page for Software, Business or Service Management, team-managed or company-managed. On Service Management also check
   `https://SITE.atlassian.net/jira/servicedesk/projects/KEY/settings/request-types`
   Case does not matter; the wording does. Empty means `Task`.
4. **`jira_url`** — `https://SITE.atlassian.net`, everything before the first `/` after the domain. No trailing path.
5. **`jira_email`** — the Atlassian account the token will belong to; the same account, not a colleague's.
6. **`jira_api_token`** — <https://id.atlassian.com/manage-profile/security/api-tokens> → **Create API token**. Copy it once. It is **not** the account password: Jira Cloud rejects passwords over the API.
7. **Permissions** — that account needs **Browse projects** and **Create issues** on the space. On Service Management it must also be an *agent*, not just a customer: `https://SITE.atlassian.net/jira/people`
8. Press **CHECK CONNECTION** — it resolves the issue type against the space and, if yours is not there, lists the names it did find.

The settings page builds links 1–3 and 7 for *your* site as soon as **Jira URL** and **Project Key** are filled in, under the **i** panel in the TICKETING block.

> Guides written before Jira Cloud still send you to `/secure/CreateProject!default.jspa` to create a project. It answers **404**. The `/plugins/servlet/project-config/KEY/…` family is alive and deliberately product-agnostic — Jira answers it with a redirect to the right page for whichever product and management style the space uses — which is why the steps above point there instead of at a product-specific address that would be wrong for half the readers.

</details>

**Fingerprint dedup** — stable identity computed from (asset, package, primary CVE) — or location for findings without a CVE. Source is NOT part of the key: the same defect reported by Trivy **and** Grype is a single finding (source `trivy+grype`, `times_seen` incremented). Internal posture (SCA) findings also flow automatically into the same lifecycle on every run.

**Workflow states** — `open → triaged → accepted | fixed` (free transitions via `PATCH /api/findings/{id}/status`, inline change in the UI). A `fixed` finding that reappears in a later report is **automatically reopened** (`reopened` incremented). Posture findings no longer observed in the asset's latest run are **auto-closed** (`fixed`).

**Remediation SLA** — due date computed at first observation based on severity (default: critical 7d, high 30d, medium 90d, low 180d; configurable in `config.json`, `sla` section). `BREACHED` badge in the UI if past due and not fixed/accepted.

The `/findings` page shows KPIs (open, SLA breached, triaged, accepted, fixed), filters by status/severity/source/**ticket**/text, and a table with inline status changes. The ticket filter separates three questions that look like one: whether a ticket exists, where it got to (`to do` / `in progress` / `done` / `unknown`), and whether it has been read back at all (`not read yet`) — `with ticket · done` next to a finding still open is the pair worth looking for. Each row lists its first three vulnerability identifiers with a **+N more** toggle that expands the rest in place, the same behaviour as the posture page; every identifier is a link — CVEs to NVD, distribution advisories (DSA/DLA/GHSA) to OSV, which is where they came from.

### 4-quater · Point-in-time audit evidence

The question an external auditor actually asks is: *"at date D1 you had N open
vulnerabilities — prove it; at date D2 you had resolved K of them — prove that
too."* The `findings` table alone cannot answer it: it is updated **in place**,
so yesterday's state is overwritten, not archived. Three mechanisms cover this.

**Append-only event ledger (`finding_events`)** — every lifecycle transition is
a **new row**, never modified:

| Event | Emitted when | Recorded transition |
|-------|--------------|---------------------|
| `created` | a fingerprint is seen for the first time | `∅ → open` |
| `reopened` | a `fixed` finding reappears in a later report | `fixed → open` |
| `status_change` | manual transition via `PATCH /api/findings/{id}/status` | `<previous> → <new>` |
| `auto_fixed` | posture finding no longer observed in the latest run | `open`/`triaged` `→ fixed` |

Each row stores the actor (`actor_id`/`actor_name`), the deterministic
`event_ts` and a `prev_hash`/`row_hash` pair chaining it to the previous event —
the same tamper-evident construction used by the scan ledger. Plain
re-observations (`last_seen`/`times_seen`) emit **no** event: they do not change
state and would only inflate the ledger without probative value.
`GET /api/audit/findings-verify` recomputes the chain.

**Point-in-time reconstruction (`GET /api/findings/as-of`)** — replays the
ledger up to a given instant:

```bash
# State on 31 March 2026 (a bare date means end of day, UTC)
curl 'http://localhost:8000/api/findings/as-of?date=2026-03-31'

# What changed between the two dates: resolved / accepted / new / still open
curl 'http://localhost:8000/api/findings/as-of?date=2026-06-30&since=2026-03-31'

# Same, including the finding list and the fingerprints behind each figure
curl 'http://localhost:8000/api/findings/as-of?date=2026-06-30&since=2026-03-31&details=1'
```

The response reports `unresolved` (open + triaged), `by_status`, `by_severity`
and, when `since` is given, a `delta` with `resolved`, `accepted`, `new`,
`still_open` and `vanished`. **`accepted` is never merged into `resolved`**:
formally accepted risk is not remediated risk, and an audit report that
conflates the two is wrong.

Findings created **before** the ledger existed have no events. They are still
reconstructed — approximately — from `first_seen`/`status_changed_at`, but they
are flagged `basis: "estimated"` and counted separately (`proven` vs
`estimated`), so the distinction between *proven* and *inferred* stays visible
to whoever reads the report. Every response also carries the outcome of the
chain verification, so figures and their integrity proof travel together.

**Sealed CVE counts (`final_hash`)** — `row_hash` is computed at insert time and
therefore cannot cover `version`/`cve_count`/`cve_ids`, which `update_scan_summary`
writes at the end of the scan. Those final values now get their own hash,
anchored to `row_hash`, sealed once per scan. Altering the CVE count directly in
the database breaks `GET /api/audit/verify` exactly like altering the
description. The verification response separates the two levels: `verified` /
`broken` for row hashes, `finals_verified` / `finals_pending` / `finals_broken`
for the seals (`finals_pending` = scans predating the seal, or never finalized —
not a breach).

**Sealed posture runs** — `posture_runs` holds the figures an auditor reads as
*"vulnerabilities detected on this date"*, so it carries the same two-level
chain as `scans`: `row_hash` over the actor and creation timestamp, linked to
the previous run, and `final_hash` sealing the run totals (`assets_scanned`,
`total_packages`, `total_vulnerable`, `total_vulns`, `avg_score`) when the run
finishes. Verified by `GET /api/audit/posture-verify`.

Those runs are also **browsable**, which they were not: the audit page listed
only the free-text threat-intelligence scans, so the most probative numbers in
the product had a proof and no document. `GET /api/audit/posture` returns the
run history — actor, sealed totals, per-asset breakdown — each row labelled
with what can actually be claimed about it:

| State | Meaning |
|---|---|
| `sealed` | signed at creation **and** sealed at the end: the totals are covered too |
| `verified` | signed and linked, but the end-of-run totals were never sealed |
| `anchored` | predates the chain; a change from the anchor date onward would be detected |
| `unsigned` | predates the chain and is not anchored — still rewritable without a trace |
| `tampered` | the run or its sealed totals do not match |

For an `editor` the run is shown with only the assets inside their visibility
cone, and the run totals are **left as sealed** rather than recomputed on the
subset: rewriting them would mean presenting a figure other than the signed one
under the label "sealed". The response says so in `scoped`.

**Coverage is part of the verdict** — a verification that answers `ok` while
covering a fraction of the rows is worse than no verification. On a real
installation the scan ledger reported `{"total":106,"verified":2,"legacy":104,
"ok":true}`: 104 rows written before the chains existed were skipped, remained
freely rewritable, and the response said nothing about it. The posture ledger —
the one holding the point-in-time vulnerability counts — was unsigned at 100%
and also answered `ok:true`.

Every `verify` endpoint now returns a three-state `verdict` and the figures it
rests on:

| Verdict | Meaning | `ok` |
|---|---|---|
| `intact` | every row verified or anchored, every value sealed, tail witnessed | `true` |
| `partial` | nothing broken, but part of the ledger **cannot be proven** — unsigned rows, or values never sealed | `false` |
| `tampered` | at least one row does not match its hash | `false` |

plus `total`, `verified`, `unsigned`, `anchored`, `unprotected`, `coverage`,
`tamper_reasons` (`broken_hash`, `broken_seal`, `anchor_mismatch`, `truncated`,
`downgraded`, `head_rewritten`, `downgraded_rows`) and the ids of any
`downgraded` rows.
`ok` now means what a reader assumes it means — *the ledger is intact* — and
`tamper_free` keeps the two failures distinct: a broken chain is an incident, a
partial one is a declared limit. `coverage` is the **proven** share (verified
over total); `protected_coverage` adds the anchored rows. Anchoring never turns
`partial` into `intact` — a row that was never signed stays unproven, whatever
protection is added on top of it later.

**Anchoring the unsigned rows (`ledger_anchors`)** — rows predating the chains
cannot be signed retroactively: nobody can prove they were not already altered,
and pretending otherwise would be fabricating evidence. They can be **anchored**:
`POST /api/audit/anchor` (admin only) records the current digest of those rows in
a signed, chained row, so from that moment any change to them is detectable.

```bash
curl -X POST http://localhost:8000/api/audit/anchor \
     -H 'Content-Type: application/json' -d '{"note":"baseline before external audit"}'
```

An anchor states *"this was the content at time T"*, **not** *"these rows were
never altered"* — the distinction stays visible in the verify response
(`anchored_at`), in the evidence report and in the UI. Anchoring is deliberately
not automatic: it is an assertion a person makes, and it is recorded in the
activity ledger with their name. The anchor table is append-only too — an anchor
you could delete would protect nothing.

**The tail of the chain, and the legacy escape hatch** — a hash chain proves a
row was not modified. It says nothing about a row that is no longer there, and
nothing about a row whose hash columns were emptied. Both gaps were exploitable
without breaking a single link:

| Attack | What the old verification answered |
|---|---|
| delete the most recent entries | `{"total":3,"verified":3,"broken":[],"ok":true}` — a shorter chain verifies perfectly, because a chain does not know how long it should be |
| null a row's `row_hash`/`prev_hash` and rewrite it | `{"verified":3,"legacy":1,"ok":true}` — indistinguishable from a pre-migration row, so it was skipped |

Two complementary defences, because the two attacks are not the same shape:

- **An unsigned row after a signed one is tampering, not history.** Rows without
  a hash are the ones written before the chain existed: by construction they are
  all at the beginning. One appearing *after* a signed row had its hash stripped.
  This needs nothing but the database, and it catches the downgrade the moment
  it happens — the offending ids are returned in `downgraded`.
- **A witness kept outside the database** (`.vfa_ledger_head.json`, mode 0600,
  git-ignored). After every append the app records, per chain, the last id, the
  row count, how many rows were signed and the head hash. Verification compares
  the database against it: fewer rows, a lower last id, a signed count that
  dropped, or a different head hash are all reported as tampering
  (`truncated`, `downgraded`, `head_rewritten`). The witness only ever moves
  forward — the first verification after a truncation must not overwrite the
  evidence of it.

Until a witness exists, the tail is not verifiable and the verdict is `partial`,
not `intact`: `POST /api/audit/anchor` establishes it along with the anchors.

> **The honest limit.** The witness protects against someone with access to the
> **database**. Someone with access to the **application host** can rewrite it
> too — that is why it is not signed: the key would live on the same machine and
> the signature would be theatre. The only real defence against a compromised
> host is a witness the host does not control (external notarisation, WORM
> storage, replication to another system). This application does not have one
> and does not pretend to.

**Append-only enforced by the database** — hash chains prove a row *was not
modified*; on their own they prevent nothing, and a chain truncated at the tail
still verifies. Postgres triggers now make append-only a constraint rather than
a convention:

| Table | UPDATE | DELETE |
|-------|--------|--------|
| `scan_results`, `posture_assets`, `posture_findings`, `posture_components`, `finding_events`, `audit_events`, `ledger_anchors` | denied | denied |
| `scans` | only the end-of-scan write; signed fields immutable, sealed values write-once | denied |
| `posture_runs` | only the end-of-run write; same rules | denied |

`UPDATE`/`DELETE`/`TRUNCATE` on those tables are also revoked from `anon` and
`authenticated`, and `DELETE`/`TRUNCATE` from `service_role` too — the
application's own credentials cannot rewrite or erase history, which is the
threat that matters. A test-only `purge_test_ledger()` function can remove rows
carrying the `_ftest_` marker and nothing else; the test suite exercises the real
endpoints and would otherwise pollute the ledger.

**Signed evidence report** — `GET /api/audit/evidence` produces the deliverable
in one call: counts at both dates, the remediation delta, and the verification
result of *all four* chains (scans, finding events, posture runs, activity), HMAC-SHA256 signed with the instance secret.

```bash
# Machine-readable, spreadsheet, and printable (browser → PDF)
curl -OJ 'http://localhost:8000/api/audit/evidence?date=2026-06-30&since=2026-03-31&format=json'
curl -OJ 'http://localhost:8000/api/audit/evidence?date=2026-06-30&since=2026-03-31&format=csv'
curl -OJ 'http://localhost:8000/api/audit/evidence?date=2026-06-30&since=2026-03-31&format=html'

# Later: is this file still the one we issued?
curl -X POST --data-binary @audit-evidence-2026-06-30.json \
     -H 'Content-Type: application/json' \
     http://localhost:8000/api/audit/evidence/verify
```

Figures and integrity proof travel together — a report claiming *"12 open"*
without stating whether the ledger is intact proves nothing, and one claiming
integrity over 2% of the rows is worse. The printable table gives one row per
chain with **Verified**, **Proven**, **Anchored**, **Protected**,
**Unprotected**, **Tail witnessed** and the broken entries, plus an overall
`integrity_verdict` (`intact` / `partial` / `tampered` / `unknown`).

Two distinctions the document never merges, because merging them is how a
report ends up overstating what it proves:

- **Proven vs protected.** *Proven* is the share of rows covered by a verified
  hash. *Protected* adds the rows that are merely anchored — a change to them
  from the anchor date onward would be detected, which is not the same as
  proving what they contained before it. A chain with 52 anchored rows and none
  signed reads *proven 0.0% — nothing proven*, not *100% covered*.
- **Empty vs intact.** A chain with no entries proves nothing. It is printed as
  `EMPTY`, it cannot carry a positive verdict on its own (`integrity_verdict`
  becomes `unknown` if no chain has entries), and when other chains do have
  entries the summary line says how many chains were empty instead of implying
  they were checked. The signature covers
every figure *and* every verification verdict, so neither the numbers nor a
failed check can be edited after export. A chain that could not be checked
(DB unreachable) is reported as `available: false`, never as a passing check.
`format=html` is a self-contained printable page: no PDF library is pulled in,
because the browser's print dialog produces the same document. For an editor the
report covers only their visibility cone, and says so in its `scope` field.

> **Known limits.** Concurrent writers can fork a chain (single-writer
> assumption). The `postgres`/`supabase_admin` roles bypass the triggers by
> design: a superuser can disable a trigger anyway, and pretending otherwise
> would be security theatre — direct Postgres access remains the trust boundary.
> The signature proves a report came from this instance unmodified; it is a
> shared-secret MAC, not a third-party-verifiable digital signature, and there is
> no external timestamping authority.

### 4-quinquies · Activity ledger — who did what (`audit_events`)

Everything above records **scanning** activity. It says nothing about the
administration of the application itself: a login, a failed login, a user
created, a role granted, an asset assigned, a configuration key rewritten or an
inventory exported left no trace at all. An admin could create an account, grant
themselves a role, read the whole fleet and export it, and the audit ledger would
show nothing. `audit_events` closes that gap: one **new row** per relevant
action, never modified, chained with `prev_hash`/`row_hash` like the other
ledgers, readable at `/audit` → **ACTIVITY** or `GET /api/audit/events`.

| Category | Actions recorded |
|----------|------------------|
| `auth` | `login` (success **and** failure, with reason), `logout`, `password_change`, `password_reset_request`, `password_reset_complete`, `account_activate`, `token_redeem` (failed) |
| `authz` | `denied` — every 403, with the endpoint and the reason (role or visibility cone) |
| `user` | `create`, `invite`, `password_reset` (admin-forced), `password_set`, `role_change` (from → to), `delete` (with the role and email of the account that no longer exists) |
| `group` | `create`, `delete` (with the membership that cascaded away), `members_set` (from/to/added/removed) |
| `assignment` | `set` (visibility cone granted or revoked, before/after), `auto` (asset auto-assigned to its creator) |
| `asset` | `create`, `update` (only the changed fields), `enabled_change`, `context_change`, `delete` |
| `config` | `update` — the changed keys with before/after; **secret values are redacted** |
| `export` | `sbom` (format, run, scope), `evidence` (dates, format, scope) |
| `finding` | `status_change` (from → to, severity, host, note), `ticket_create` (data leaving to GitHub/Jira), `ticket_refresh` (state read back from the tracker), `export` (who took which findings out, how many, under which filters) |
| `scan` / `posture` / `ingest` | `scan.run`, `scan.local`, `posture.scan_start`, `posture.scan_complete`, `ingest.import` |

Each row carries the actor (`actor_id`/`actor_name`/`actor_role`), the target,
the outcome (`success` / `failure` / `denied`), the source IP and user agent, and
a structured `detail`. Two deliberate design points:

- **The HTTP response and the ledger say different things.** A failed login
  answers *"invalid credentials"* whatever the cause (no user enumeration), while
  the ledger distinguishes `bad_password` from `unknown_user` from `inactive` —
  a credential attack and an account-enumeration sweep must not look identical to
  an auditor. Same for `auth.password_reset_request`, which records whether the
  address matched.
- **Secrets never enter the ledger.** Values under keys such as `password`,
  `api_key`, `*_token`, `*_secret` are stored as `[redacted]`: the ledger states
  *that* a key was rewritten, never its value. The match is on the exact key
  name, so plain flags like `must_change_password` stay readable.

```bash
# Who changed what, most recent first
curl 'http://localhost:8000/api/audit/events'
# Only denied attempts, one actor, one date range
curl 'http://localhost:8000/api/audit/events?outcome=denied&actor=alice&date_from=2026-08-01'
# Has anyone rewritten the activity ledger?
curl 'http://localhost:8000/api/audit/events/verify'
```

RBAC: `admin`, `manager` and `auditor` read everything; `editor` sees **only its
own** activity (the ledger attributes actions to identified people, so a scoped
role does not get to read other people's administrative activity); `viewer` and
`stakeholder` get 403. The table is append-only at the database level like the
others, and its chain verdict is included in the signed evidence report — a
report certifying the counts but silent on the integrity of *who did what* only
covers half of the audit question.

> **Known limit.** Ledger writes are best-effort: if Supabase is unreachable the
> user's operation still succeeds and the event is lost rather than blocking the
> application. The gap is visible (`INTEGRITY N/A` in the UI), not hidden.

### 5 · Asset management (`/assets`)

Full CRUD with:

- **Automatic encryption** — password encrypted with `encdec` on create/edit; never exposed in plaintext by the API
- **NOT ENCRYPTED badge** — orange warning if the password is plaintext (legacy format)
- **Advanced health check** — ACTIVE column with 4 states:

| Badge | Condition |
|---|---|
| 🔴 NOT AVAILABLE | Host not reachable over TCP |
| 🟢 AVAILABLE | Reachable, no credentials |
| 🟢 SSH OK | Reachable + SSH login succeeded (password decrypted) |
| 🟠 SSH FAIL | Reachable + SSH login failed or password not encrypted |

- The health-check SSH login uses the password decrypted via `encdec`; if the password isn't encrypted (missing `ENC:`) the outcome is automatically SSH FAIL

### 6 · Dashboard (`/`)

Layout (top to bottom):

1. **KPI cards** — Verified Assets, Active Vulnerabilities, Security Posture Score
2. **THREAT INTELLIGENCE QUERY** + **SCAN_ENGINE_TTY1** (real-time console output)
3. Scan progress bar, replaced at the end of the scan by **SCAN RESULT**
4. **PRODUCT MAP · HOSTS & LINKED LIBRARIES** (graph) + **ASSET AUTHENTICATION** (status bars)

The console keeps its own palette, so its messages stay readable in both themes
(light text on the dark terminal, dark text on the light one).

#### SCAN RESULT

Shown when a scan ends. Four tiles and a table, so the outcome does not have to
be read back line by line from the console:

| Tile | Meaning |
|---|---|
| FOUND ON | hosts where the product was seen, out of the hosts scanned |
| VULNERABLE | of those, how many run an affected version (+ how many are uncertain) |
| NOT PRESENT | the host answered and the product was not there |
| NOT VERIFIED | no connection, unresolvable name or no banner: the product is *unknown* there, not absent. Listed by name; hovering shows the reason |

A line states what the verdict was compared with: the version in the query (a
real comparison), a range inferred by the AI when the query has no version (to be
checked: it can change between runs, and `all` flags every installed version), or
nothing (presence only → uncertain). Versions are compared on their numeric
release: `9.6p1` (OpenSSH portable) is 9.6, and a Debian epoch/revision
(`1:8.2p1-4ubuntu0.13`) is ignored. The table lists the hosts where the product was
found, worst first (up to 8; EXPORT XLS exports all). Each scan result carries
`checked: false` when the host could not be verified.

**The last scan persists.** Scans are already recorded in the scan ledger
(`scans` + `scan_results`, which now also keep `checked` and the libraries read
over SSH). On load the dashboard asks `GET /api/scan/last` for the current user's
last *completed* scan and restores result, map, export and date — so clicking a
host (which opens its findings) and coming back loses nothing. An interrupted scan
is not restored; the previous completed one is. **CLEAR** hides it from the
dashboard only (the ledger is append-only and keeps it, see Audit); the next scan
shows up again. Scoped roles get their visibility cone only.

#### PRODUCT MAP · HOSTS & LINKED LIBRARIES

Canvas map around the identified product (central body):

- **Squares** — the hosts where the scan found it, coloured by verdict (red
  vulnerable, amber uncertain, green not affected). They come from every kind of
  check, banner included.
- **Circles** — the libraries the product binary actually links, measured over SSH
  on authenticated Linux hosts where it is installed (`ldd`, then `dpkg -S` /
  `rpm -qf`; base libraries filtered out). Dashed ring/edges: a library pulled in by
  another library (`DT_NEEDED`). Size = known CVE, glow = exploit probability, from
  the latest posture run.

Banner-only, Windows or unreachable hosts appear as squares but cannot provide
libraries — a limit of the evidence, not a bug.

| State | Visual |
|---|---|
| Idle (no scan) | Rotating demo: the graph switches product every 3s with a `LIVE DEMO` badge |
| Scan in progress | Graph-style **loader**: central node with spinner, rotating rings, pulsing placeholder nodes; legend with shimmer skeleton |
| Found | Host squares (+ library circles when SSH data exists); beside them hosts and libraries, worst first, and a hover readout |
| Not found | Central body only: *“{product} was not found on any of the N host(s) that answered”* |

#### ASSET AUTHENTICATION

Panel with 4 horizontal bars updated in real time via health check:

| Bar | Color | Counts |
|---|---|---|
| NOT AVAILABLE | Red | Unreachable hosts |
| AVAILABLE | Green | Reachable without credentials |
| SSH OK | Cyan | Verified SSH login |
| SSH FAIL | Orange | Reachable but login failed |

`CHECKING…` spinner active during checks; counters update asset by asset.

#### IDENTIFICATION PIPELINE

3 steps tied to real scan SSE events:

| Step | Activates on | Completes on |
|---|---|---|
| Parsing Input | Scan start | `target` event |
| OSINT Correlation | `target` event | First `result` event |
| Active Detection | First `result` | `done` event |

Visual states: `idle` (gray) → `running` (pulsing cyan) → `done` (green ✓) → `error` (red).

### 7 · UI pages

| Path | Content |
|----------|-----------|
| `/login` | Sign-in page + "forgot password" self-service |
| `/activate` | Account activation / password reset via one-time link (no session needed: the token is the credential) |
| `/change-password` | Password change, also in forced mode (first login, admin reset, expired rotation) |
| `/` | Dashboard: scan, console, product graph, posture |
| `/assets` | Asset inventory management with password encryption, SSH health check and per-asset user/group assignments (visibility cones) |
| `/audit` | History of scans saved on Supabase |
| `/findings` | Unified findings: external scanner report import, dedup, workflow states, SLA |
| `/sbom` | SBOM: packages detected in the latest posture (SCA) scan, with CVE count per package; CycloneDX 1.5 / SPDX 2.3 export |
| `/intel` | Manual OSINT lookup for a product/version |
| `/settings` | AI and search engine configuration via UI (admin/manager) |
| `/admin` | Users, groups and membership management (admin only) |

---

## Optional add-on — analysis agent (`vfa-agent`)

This core is and stays free and open source under Apache 2.0. A separate,
proprietary add-on can be installed on top of it: **`vfa-agent`**, an analysis
agent that reads the data this application already holds — assets, CVEs,
findings, network exposure — and says **what to fix first and why**.

It is not part of this repository and it is not required. Without it the
application runs exactly as it does now: the hook is four lines in `app.py`
that do nothing when the package is absent.

```python
try:
    from vfa_agent import router as agent_router
    app.include_router(agent_router)
except ImportError:
    pass    # add-on not installed
```

### How it works, in short

- **It is installed like any pip package** at deploy time, from a wheel. It
  never downloads code at runtime: a security product that fetched and executed
  remote code would not survive a customer's own review.
- **It reads, it does not write.** It touches none of your assets and none of
  your findings. It writes only to its own `agent_*` tables and to the activity
  ledger, where every analysis it produces is recorded.
- **It proposes, it never executes.** No automatic remediation, no tickets
  opened by itself, no findings closed. It produces priorities, analyses and
  drafts that a person approves — and a reviewer can correct a draft before
  approving it.
- **It obeys the same visibility cones.** An agent page never shows an asset
  you would not see navigating this application, because it asks this
  application's own `visible_asset_ips`.
- **The model stays where you put it.** It uses the LLM already configured in
  `config.json` -> `ai`: Ollama on your own machine, or Claude via API. Local
  inference is a first-class option, not a fallback.
- **It needs a licence key**, pasted in Settings (section `agent`). On expiry
  it degrades gently: new analyses stop, everything already produced stays
  readable, and there is a 14-day tolerance for slow renewals.

### Installation

```bash
./start.sh update      # → "Analysis add-on (vfa-agent: install, licence, uninstall)"
```

The menu asks for two things, in this order:

1. **the licence key**, which is the gate;
2. **the package path** — the `.whl` file you were supplied, a directory
   holding it (a wheelhouse, for machines without network access), or the
   source directory.

It then installs the package, verifies the key, counts the assets in the
inventory against the cap the licence declares, and **only if the key validates
and the operator accepts the count** writes it to `config.json`, applies the
add-on's migrations and reloads the PostgREST schema. If the key does not validate — expired beyond the
tolerance window, tampered with, not issued for this product — the package is
uninstalled again and `config.json` is left untouched.

### The asset cap

A licence declares `max_assets`. At install the menu counts what is actually in
the inventory and shows the comparison:

```
  Assets   : 13 of 100 hosts (14 rows, 10 enabled)
```

**Distinct hosts** are counted, not rows: the same host entered twice is an
inventory mistake, not an extra asset to pay for. Disabled assets still count —
they stay in the inventory, and disabling them the day before a check would
make the cap a formality.

Over the cap, the install stops and asks:

```
  ⚠  Over the licensed cap by 8 hosts.
  The inventory exceeds what this licence covers.
  Install anyway? (y/n) [n]:
```

Answering no removes the package and leaves `config.json` untouched. Answering
yes proceeds and records the decision on screen. This is a commercial term, not
a security control — on an on-premise install anyone can work around it — so it
is measured and stated rather than pretended to be enforced. The comparison
stays visible in **Licence status**, so an installation that drifted past its
cap is not something you have to remember.

The count goes through `SUPABASE_URL` and the service key — the same path the
application itself uses — so it is always the inventory the application reads,
not whatever database happens to be running locally. If that address does not
answer, the count is skipped (`not counted — <url> did not answer`) and the
install proceeds.

### Which database the migrations reach

The application talks to PostgREST over HTTP at `SUPABASE_URL`. Migrations need
SQL, and the only SQL path this script has is the Postgres container of the
local stack — a different road to what must be the same database. The menu
checks which, and never assumes:

| situation | what happens |
|---|---|
| `SUPABASE_URL` is local and the container holds this application's tables | migrations applied, RLS enforced, PostgREST reloaded |
| `SUPABASE_URL` points elsewhere | nothing is written; the menu prints the `.sql` files to apply by hand and the `notify pgrst` that follows them |
| a local Postgres is up but has no `assets`/`findings` tables | nothing is written — it is not this application's database; same manual instructions |
| no local Postgres at all | deferred to the next `./start.sh`, which applies them after the stack is up |

A schema that could not be applied does not undo the installation: the package
and the key stay, and the Agent pages fail on missing tables until the SQL is
applied. The alternative — a green tick over a database nobody wrote to — is
worse than an explicit instruction.

The order is deliberate but it does mean the package is installed before the
key is checked: the verifier ships inside the package, because the signature it
checks is the add-on's own. A package without a valid key is inert — no menu
entry, and the analysis routes answer 402.

Installing or removing the package needs a restart, because the router is
attached when `app.py` is imported. **Changing the licence key does not:** the
key is read on every request, so the menu entry appears as soon as a valid key
is in place, and only while the licence is active.

By hand, if you prefer:

```bash
source .venv/bin/activate
pip install vfa_agent-<version>-py3-none-any.whl     # wheel supplied to you
# apply the add-on's migrations (vfa_agent/migrations/*.sql) in order, then:
#   notify pgrst, 'reload schema';
# paste the licence key in Settings, section 'agent'
```

The path you used is remembered in `.agent_source` (git-ignored, installer
state only — nothing the application reads) and offered as the default next
time. With no memory yet, the default is the newest wheel in `../vfa-agent/dist`
if there is one, then `../vfa-agent` itself.

### Updating the package

Same menu → **Update package (new wheel, keeps the licence)**. It asks only for
the path, installs over the current version, reapplies the migrations (a new
version may carry new ones) and reports `0.1.0 → 0.2.0`. The licence is not
asked for and not touched: the key has nothing to do with which build of the
code is installed. If the key no longer validates against the new version, the
menu says so and the package stays — it simply produces no analyses until a
valid key is entered.

A wheel rebuilt with the *same* version number is installed too: pip considers
it already satisfied, so the menu detects the unchanged version and forces the
reinstall.

### Uninstallation

Same menu → **Uninstall add-on**. It removes the package and clears the licence
key. The `agent_*` tables are **kept**: they hold saved analyses and drafts
approved by people, and they are reused if you install the add-on again.
Dropping them is a separate question that has to be answered by typing `DROP`.
The `agent.*` entries already written to the activity ledger stay there — the
ledger is tamper-evident and nothing deletes from it.

### What it adds to the interface

A new **Agent** entry in the navigation, leading to:

| Page | What it gives you |
|---|---|
| Briefing | the ranked list of what to fix first, with the reason for every point of the score |
| Finding analysis | exploitability, reachability, correlation across scanners, false-positive signals, and a remediation and ticket draft to approve |
| What changed | new findings, findings that came back after being closed, SLAs missed, and data that disappeared without being closed |
| Ask | questions in plain language about your own data, answered from it |

The full description of every feature, page by page, is in the user manual:
[13 · Analysis agent](static/manuale_uso/13-agent.html).

## Configuration (`config.json`)

```jsonc
{
  "ai": {
    "provider": "ollama",           // "ollama" | "claude"
    "ollama_url": "http://localhost:11434/api/generate",
    "ollama_model": "qwen2.5:7b",
    "claude_api_key": "",
    "claude_model": "claude-haiku-4-5-20251001",
    "ai_remediation": false
  },
  "search_engine": {
    "provider": "duckduckgo",       // "duckduckgo" | "serper"
    "serper_api_key": "",
    "min_osint_hits": 2,
    "min_osint_query": 4
  },
  "scanner": {
    "simulate_auth": true,          // false = real SSH
    "socket_timeout": 4
  },
  "osv": {
    "url": "https://api.osv.dev/v1/query",
    "timeout": 15
  },
  "smtp": {                         // invitation/reset emails (empty host = disabled)
    "host": "",
    "port": 587,
    "username": "",
    "password": "",
    "use_tls": true,                // STARTTLS
    "from_addr": "",
    "base_url": "http://localhost:8000"   // base of the links inside emails
  },
  "auth": {                         // authentication policy
    "rotation_days": 0,             // 0 = rotation disabled (NIST 800-63B)
    "min_password_len": 12,
    "invite_ttl_hours": 48,
    "reset_ttl_hours": 4,
    "max_attempts": 5,              // failed logins per username before lockout
    "ip_max_attempts": 20,          // failed logins per source address
    "window_seconds": 900           // sliding window of the two counters
  },
  "sla": {                          // remediation SLA days per severity
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "unknown": 90
  },
  "ticketing": {                    // remediation tickets from findings
    "provider": "",                 // "github" | "jira" | "" (disabled)
    "github_token": "",
    "github_repo": "",              // "owner/repo"
    "jira_url": "",                 // "https://org.atlassian.net"
    "jira_email": "",
    "jira_api_token": "",
    "jira_project_key": "",
    "jira_issue_type": "Task"       // exact name; a JSM project has no "Task"
  }
}
```

---

## Asset inventory (Supabase `assets` table)

The inventory lives in the `public.assets` table (local Supabase). Columns:
`ip`, `username`, `password` (encrypted `ENC:<hex>`), `os_type` (`linux`/`windows`),
`os_major_version`, `enabled`, plus the business context that drives contextual
risk: `environment`, `internet_facing`, `criticality`.

- Plaintext password → ⚠️ NOT ENCRYPTED badge; health check SSH FAIL
- `ENC:<hex>` password → encrypted with encdec; health check performs a real login

**Migration from the legacy `assets.txt`**: on first read, if the table is
empty and `assets.txt` exists, the file is automatically imported and
renamed to `assets.txt.migrated` (backup).

### Perimeter import (CSV / XLSX)

Adding a perimeter one row at a time is fine for three assets and unworkable
for eighty. The **IMPORT PERIMETER** bar in `/assets`, under the manual form,
takes a CSV or XLSX file with **fixed columns** and turns it into inventory
rows — but not before checking, host by host, that what the file claims is
actually out there.

The file is read **in the browser** (the same vendored SheetJS the exports
use, so no new server dependency); what reaches the server is rows, and the
server is the only one that decides which of them are importable.

**Columns** (`asset_import.COLUMNS`, served by `GET /api/assets/import/template`
so the downloaded template and the validator cannot drift apart):

| Column | Required | Values |
|---|---|---|
| `ip` | ✅ | IPv4/IPv6 address or DNS name |
| `username`, `password` | — | both or neither (half a credential is an error) |
| `os_type` | ✅ | `linux` \| `windows` |
| `os_major_version` | — | free text (`Ubuntu 22.04`) |
| `enabled`, `internet_facing` | — | `yes` / `no` |
| `environment` | — | `production` \| `staging` \| `dev` \| `unknown` |
| `criticality` | — | 1–5 |

An address that does not parse is an **error**, not a warning. DNS labels are
allowed to be numeric, so without an explicit rule `999.999.999.999` would pass
as a valid *name*, get probed, obviously not answer, and surface as a banal
"host is off" warning — confirm that, and an asset that can never be scanned
enters the inventory. RFC 1123 §2.1 forbids precisely this, requiring a
hostname's rightmost label not to be all-numeric.

The template ships **two example rows** — one authenticated asset and one
without credentials — with IPs in `192.0.2.0/24` (RFC 5737 documentation
range, not routable): an example imported by distraction cannot put someone
else's host under scan.

**Nothing is written until the check has run.** `POST /api/assets/import/preflight`
opens a TCP probe (80, 443, 22, 8080) on every importable row and, where the
row carries a complete credential, attempts a real SSH login — no login is
attempted towards a host that did not answer, since the outcome would speak
about the host and not about the credential. Four verdicts:

| Verdict | Imported? |
|---|---|
| **OK** | yes |
| **WARNING** — silent host, refused credentials, host key missing from `known_hosts` | only with `acknowledge_warnings: true` |
| **ERROR** — malformed data, including an address written wrong (`999.999.999.999`, `192.0.2.300`, `192.0.2`, `008.8.8.8`) | **never**; the other rows still go through |
| **DUPLICATE** — same IP earlier in the file, or already in the inventory | no |

Without confirmation the probes are **run again** at write time: the verdict
shown to the operator is information, not a pass the browser can replay.
Both the check (`asset.import_preflight`) and the import
(`asset.import`, carrying `acknowledged_warnings`) are written to the
activity ledger — probing third-party hosts with credentials supplied by
whoever uploads the file is exactly the activity a ledger has to be able to
reconstruct. Ceiling of **500 rows per import**: every row costs a network
probe, and a fifty-thousand-row file would not be an import but a network
scan launched from a form.

The duplicate check ignores the visibility cone, so an editor cannot create a
duplicate of an asset they cannot see; rows an editor imports are
auto-assigned to them exactly as `POST /api/assets` does.

---

## Supabase persistence (local, Docker)

Stack: Postgres + PostgREST + Studio + nginx. Data in `supabase/volumes/db/data`.

| Service | URL |
|----------|-----|
| Studio GUI | http://localhost:3001 |
| REST API | http://localhost:8001/rest/v1/ |
| Postgres | localhost:5432 |

Schema:
- `scans` — one row per scan (product, version, CVE summary); audit ledger columns: actor, `prev_hash`/`row_hash` (immutable fields) and `final_ts`/`final_hash` (version + CVE count sealed at end of scan)
- `scan_results` — one row per asset (ip, method, vuln\_match, cve\_count, cve\_ids)
- `posture_runs` / `posture_assets` / `posture_findings` / `posture_components` — Full Posture (SCA) + SBOM; `posture_runs` carries the same audit chain as `scans` (actor, `prev_hash`/`row_hash`, `final_hash` over the run totals)
- `findings` — unified findings: fingerprint (dedup), source, severity, cve\_ids, cwe\_ids, status, SLA, reopen/observation counters, ticket\_ref/ticket\_url
- `finding_events` — **append-only** lifecycle ledger (one row per transition: actor, from/to status, `event_ts`, hash chain); the source of point-in-time audit evidence, since `findings` is updated in place
- `audit_events` — **append-only** activity ledger (one row per action: category, action, outcome, actor, target, redacted `detail`, source IP, hash chain); answers "who did what" for authentication, authorisation, user/group administration, assignments, configuration and exports
- `ledger_anchors` — **append-only** baseline anchors: digest of the rows that predate the hash chains, so they stop being freely rewritable from the anchor date onward

The ledger tables (`scans`, `scan_results`, `posture_*`, `finding_events`, `audit_events`) are
**append-only at database level**: `BEFORE UPDATE OR DELETE` triggers reject
rewrites and deletions, and the matching privileges are revoked from the roles
the application uses. Only the one legitimate end-of-run write is allowed, and
only until the row is sealed. See [Point-in-time audit evidence](#4-quater--point-in-time-audit-evidence).

Env overrides: `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SUPABASE_PERSIST=0`.

Secrets are **per installation**. On first run `supabase/setup.sh` creates
`supabase/.env` (mode `600`, not versioned) with a random `JWT_SECRET`, a random
`POSTGRES_PASSWORD` and the `ANON_KEY` / `SERVICE_ROLE_KEY` JWTs signed with that
secret (`supabase/gen_secrets.py`; template in `supabase/.env.example`). The app
reads `SERVICE_ROLE_KEY` from that file unless `SUPABASE_SERVICE_KEY` is set.

Installations created before this change shipped the demo secrets that were
committed to the repository. `setup.sh` recognises them and replaces them; it
then sets the new password on **every** Postgres login role, because the
image only applies `POSTGRES_PASSWORD` to an empty data volume. Data is kept.
Restart the app after `setup.sh` rotates the keys (`./start.sh` does both in
order). To rotate on purpose: delete `supabase/.env` and run `./setup.sh`.

---

## Authentication & RBAC (visibility cones)

Every page and API requires a session. Sign in at `/login`; sessions are
HttpOnly cookies signed with HMAC-SHA256 (12 h TTL). On first startup the app
seeds a default administrator:

> **Default credentials: `admin` / `admin`** — the password change is
> **forced at first login** (the app redirects to `/change-password` and
> blocks everything else until the password is changed).

### Roles

| Role | Summary |
|------|---------|
| **admin** | Everything, including application configuration and user/group management |
| **manager** | Everything except writing configuration and managing users; manages asset assignments; full audit |
| **editor** | Works **only inside the visibility cone**: the assets assigned to them directly or through one of their groups |
| **auditor** | Read-only over the **whole fleet**, plus the audit ledger, point-in-time evidence and signed report. Writes nothing at all; asset usernames redacted |
| **viewer** | Read-only over the **whole fleet**: no scans, no imports, no exports, no audit; usernames redacted |
| **stakeholder** | Read-only **inside the visibility cone**: sees only the assets assigned to them or to one of their groups, and cannot write anything — not even there |

**Why `auditor` exists as a separate role.** The people who need the audit
ledger — CISO, compliance officer, external auditor — previously had to be
given `manager`, which also grants scans, imports, status changes and
assignment management. That is far more authority than an observer should
hold. The audit routes were gated by the *writer* dependency, i.e. a read
protected by a write alias ("anyone who is not a viewer"), which left out
precisely the person whose job is to read it.

It is a distinct role rather than a wider `viewer` for two reasons: the ledger
exposes `actor_name`, i.e. activity attributable to an identified person — a
different sensitivity class from vulnerability counts — and widening `viewer`
would grant that retroactively to every viewer account already created.

**Why `stakeholder` exists as a separate role.** Write permission and asset
visibility are two independent axes, but until this role only one combination
of "restricted" existed: `editor`, scoped *and* able to write. A non-security
asset owner — the department head who has to see the patch status of their own
twelve servers — had to be given either `viewer` (reads the entire fleet,
including other departments' critical findings) or `editor` (sees only their
own assets, but can edit them and launch scans against them). `stakeholder`
fills the empty cell: read-only **and** scoped. It carries no audit access, for
the same `actor_name` reason that keeps the ledger out of `viewer`.

The distinction is enforced by two disjoint lists in `auth.py` —
`UNSCOPED_ROLES` (who sees the whole fleet) and `READONLY_ROLES` (who cannot
write) — and every read endpoint filters through `visible_asset_ids()` /
`visible_asset_ips()` by the `scoped` property, never by role name, so the new
role inherits the cone with no per-endpoint changes.

> **Upgrading an existing installation.** The `users.role` CHECK constraint
> lists the roles explicitly, and Postgres `init/` scripts only run on a fresh
> volume — so on an existing database, creating a user with a newly added role
> fails until the constraint is replaced. `01-schema.sql` carries an idempotent
> `DO $$` block that swaps it (it triggers on any constraint that predates the
> newest role, so a database still stuck before `auditor` is fixed in the same
> pass); to apply it to a database that is already running, without recreating
> the volume:
>
> ```bash
> docker exec -i vfa-supabase-db psql -U postgres -d postgres <<'SQL'
> ALTER TABLE public.users DROP CONSTRAINT users_role_check;
> ALTER TABLE public.users ADD CONSTRAINT users_role_check
>   CHECK (role IN ('admin','manager','editor','auditor','viewer','stakeholder'));
> SQL
> docker kill -s SIGUSR1 vfa-supabase-rest   # reload the PostgREST schema cache
> ```

### Visibility cone

The scope of the **scoped roles** — `editor` (writes inside the cone) and
`stakeholder` (only reads it) — is defined by **asset assignments**, managed
from the `ASSIGNED TO` column of the `/assets` page (admin/manager only):

- an asset can be assigned to one or more **users** and/or **groups**;
- a user can belong to **multiple groups** (managed in `/admin`);
- a scoped user sees an asset if it is assigned to them **or** to a group they belong to;
- an unassigned ("orphan") asset is visible only to admin/manager/auditor/viewer;
- an editor creating an asset gets it **auto-assigned** to themselves (or to one
  of their groups via `assign_group_id`), so they can never create assets
  outside their own cone;
- editors **cannot** change assignments (self-escalation prevention): only
  admin and manager can;
- a stakeholder with no assignment sees an **empty** inventory, not the whole
  fleet: the cone fails closed.

Aggregates are **recomputed inside the cone**, not masked: a scoped user's
`/api/risk` score is calculated only on their assets, so nothing leaks about
the rest of the fleet. In `/api/risk/trend` the per-run global counters are
omitted for scoped roles for the same reason.

### Permission matrix

| Endpoint | admin | manager | editor | auditor | viewer | stakeholder |
|---|---|---|---|---|---|---|
| `GET /api/assets`, `/api/assets/all` | all | all | only assigned assets | all, `username` redacted | all, `username` redacted | only assigned assets, `username` redacted |
| `POST /api/assets` | ✅ | ✅ | ✅ auto-assigned to self/own group | 403 | 403 | 403 |
| `PUT /api/assets/{id}/assignments` | ✅ any user/group | ✅ any user/group | 403 (self-escalation) | 403 | 403 | 403 |
| `PUT/PATCH/DELETE /api/assets/{id}` | ✅ | ✅ | ✅ only in scope | 403 | 403 | 403 |
| `GET /api/assets/import/template` | ✅ | ✅ | ✅ | 403 | 403 | 403 |
| `POST /api/assets/import/preflight` | ✅ | ✅ | ✅ | 403 | 403 | 403 |
| `POST /api/assets/import` | ✅ | ✅ | ✅ auto-assigned to self/own group | 403 | 403 | 403 |
| `GET/POST/PUT/DELETE /api/users` | ✅ | GET only | 403 | 403 | 403 | 403 |
| `GET /api/groups` | ✅ all | ✅ all | own groups only | 403 | 403 | 403 |
| `POST/DELETE /api/groups`, `PUT .../members` | ✅ | 403 | 403 | 403 | 403 | 403 |
| `GET /api/findings` | all | all | findings of assigned assets | all, read-only | all, read-only | assigned assets only, read-only |
| `POST /api/findings/import` | ✅ | ✅ | ✅ out-of-scope rows skipped (with count) | 403 | 403 | 403 |
| `PATCH /api/findings/{id}/status` | ✅ | ✅ | ✅ only in scope | 403 | 403 | 403 |
| `POST /api/findings/{id}/ticket` | ✅ | ✅ | ✅ only in scope | 403 | 403 | 403 |
| `POST /api/findings/tickets/refresh` | ✅ | ✅ | ✅ own cone only | 403 | 403 | 403 |
| `POST /api/findings/export` (audit context) | ✅ | ✅ | ✅ own cone only | ✅ | ✅ | ✅ own cone only |
| `POST /api/findings/scan-local` | ✅ | ✅ | ✅ `asset_ip` required and in scope | 403 | 403 | 403 |
| `GET /api/scan`, `/api/posture/scan` | ✅ | ✅ | only assigned assets | 403 | 403 | 403 |
| `GET /api/scan/last` (own last completed scan) | own | own | own, cone only | own | own | own, cone only |
| `GET /api/settings` | ✅ | ✅ read | 403 | 403 | 403 | 403 |
| `POST /api/settings` (app configuration) | ✅ **admin only** | 403 | 403 | 403 | 403 | 403 |
| `POST /api/settings/ticketing/check` | ✅ **admin only** | 403 | 403 | 403 | 403 | 403 |
| `GET /api/risk`, `/api/risk/trend` | all | all | recomputed on the cone only | all | all | recomputed on the cone only |
| `GET /api/sbom` | full | full | cone only | full | full | cone only |
| `GET /api/sbom/export` | full | full | cone only | **full** | 403 | 403 |
| `GET /api/audit` | **all** | **all** | own-scope results only | **all** | 403 | 403 |
| `GET /api/findings/as-of` (point-in-time evidence) | **all** | **all** | cone only, counts recomputed | **all** | 403 | 403 |
| `GET /api/audit/verify`, `/api/audit/findings-verify`, `/api/audit/posture-verify` | ✅ | ✅ | ✅ | ✅ | 403 | 403 |
| `GET /api/audit/evidence` (signed report) | full | full | cone only, stated in `scope` | **full** | 403 | 403 |
| `POST /api/audit/evidence/verify` | ✅ | ✅ | ✅ | ✅ | 403 | 403 |
| `GET /api/audit/events` (activity ledger) | **all** | **all** | own activity only | **all** | 403 | 403 |
| `GET /api/audit/posture` (posture run history) | **all** | **all** | own-cone assets only | **all** | 403 | 403 |
| `GET /api/audit/events/verify` | ✅ | ✅ | ✅ | ✅ | 403 | 403 |
| `POST /api/audit/anchor` (baseline anchor) | ✅ **admin only** | 403 | 403 | 403 | 403 | 403 |

Notes:

- **`POST /api/settings` is admin-only by design**: configuration holds
  secrets (API keys, ticketing credentials) and whoever writes it can redirect
  ticketing/LLM traffic — that is a global privilege, no per-cone variant makes sense.
- **`GET /api/scan` is an action, not a read**: the HTTP verb is misleading —
  the scanner touches assets with credentials, so it is denied to viewers
  and auditors alike.
- **The audit family is guarded by a read dependency, not a write one.**
  `_audit_reader` (`admin`, `manager`, `editor`, `auditor`) covers `/audit`,
  `/api/audit*` and `/api/findings/as-of`; `_writer` (`admin`, `manager`,
  `editor`) stays on the routes that actually change state. Adding a role to
  one no longer silently grants the other.
- **The activity ledger narrows `editor` further**: it is inside `_audit_reader`,
  but `GET /api/audit/events` returns only the events whose actor is the editor
  themselves. Scan results are filtered by asset cone; administrative activity
  has no cone to filter by, so the only defensible scope is "your own".
- **`auditor` gets SBOM export but not scans**: a CycloneDX/SPDX file is
  read-only data and a normal audit deliverable, while a scan authenticates
  against hosts.
- **`stakeholder` reads the cone and nothing else**: same 403s as `viewer` on
  every write and on the whole audit family, but the reads it does get are
  narrowed to the assets assigned to them. `GET /api/asset/health` stays
  available because it is confined to assets in scope — for a stakeholder that
  means probing only their own hosts, a strictly narrower reach than `viewer`.
- **Batch import with mixed hosts**: an editor importing a Trivy/Grype report
  containing out-of-scope hosts gets those rows silently skipped with a count
  in the response (`skipped_out_of_scope`), so CI pipelines don't break.

### User onboarding via email (invitation links)

New users are **invited, not provisioned with a password**: the admin never
knows (or transmits) anyone's password.

```
Admin (/admin): INVITE USER with username + email + role
      │
      ▼
App generates a one-time token (32 random bytes)
  → only its SHA-256 hash is stored, with a 48 h expiry
      │
      ▼
Email to the user with the activation link  /activate?token=…
  (if SMTP is not configured, the link is shown to the admin
   for manual delivery — the flow still works without email)
      │
      ▼
User opens the link and chooses their own password (policy: min 12 chars)
      │
      ▼
password set + account activated + email implicitly VERIFIED
  (only the inbox owner could open the link) + token burned
```

Related flows, all built on the same one-time token mechanism:

- **Password reset (admin-driven)** — `SEND RESET` button in `/admin`: the
  user receives a reset link; the admin never types a password.
- **Forgot password (self-service)** — "Password dimenticata?" on the login
  page → `POST /api/forgot {email}`. The response is always identical whether
  the email exists or not (no user enumeration).
- **Temporary password (fallback)** — if the admin does set a password
  directly (API `PUT /api/users/{id}` with `password`), the account is marked
  `must_change_password`: at the next login the user is forced to change it
  before doing anything else.
- **Password rotation** — `auth.rotation_days` in `config.json` (Settings →
  "EMAIL (SMTP) & AUTH POLICY"). When the password is older than the policy the
  next request forces a change. **Default `0` = disabled**, per NIST 800-63B
  (mandatory periodic rotation encourages weak incremental passwords); enable
  it only if a compliance framework requires it.
- **Global logout on password change** — session tokens carry their issue
  time; any session issued *before* the last password change is rejected. A
  password change/reset instantly invalidates every other open session.
- **Logout revokes the session server-side** — every session token carries its
  own random id (`jti`). Signing out stores its SHA-256 in `revoked_sessions`,
  so a copied token stops working at that moment instead of living until its
  12-hour expiry. Only that session is closed: the same user stays signed in on
  other devices. If the revocation list cannot be read the request is refused.
  Rows are dropped once the token would have expired anyway. Tokens issued
  before v1.0.81 (no `jti`) are no longer accepted: sign in once after updating.
- **Brute-force brake** — failed logins are counted on a sliding window, per
  username *and* per source address (`auth.max_attempts`, `auth.ip_max_attempts`,
  `auth.window_seconds`). Over the threshold `/api/login` answers `429` with
  `Retry-After` without even evaluating the password, and the login page shows
  the remaining time. Unknown usernames are counted exactly like real ones, so
  "goes into lockout" never confirms that an account exists. A correct login,
  a password change or an admin reset clears the account counter; the counter
  per address is not cleared by someone else's success.
  The state lives in memory (single uvicorn worker) and is rebuilt from
  `audit_events` at startup, so a restart neither forgets a lockout nor
  resurrects one an admin has already lifted.
- **Unlock from the console** — the `ACCESS` column in `/admin` shows a padlock
  per user: closed and red with a live countdown when the account is locked
  (click it to unlock immediately), open with the `n/max` counter when failures
  are accumulating. Unlocking is admin-only (`POST /api/users/{id}/unlock`) and
  is recorded as `auth.unlock` in the activity ledger.
- **Client address behind a proxy** — `X-Forwarded-For` is trusted only when
  `VFA_TRUST_PROXY=1`. Exposed directly, the app would receive that header from
  the client itself: the `src_ip` of every audit event, and the per-address
  brake above, would believe whatever the caller declares. Set it in the unit
  file / compose env only when a reverse proxy rewrites the header.

SMTP is configured in Settings (admin only): host, port, STARTTLS, credentials
(masked like the other secrets), sender and the base URL used in email links.
Empty host = email disabled, invitation links are handed to the admin manually.

### Data model (Supabase)

```
users             (id, username UNIQUE, password_hash, email UNIQUE,
                   email_verified_at, is_active, must_change_password,
                   password_changed_at,
                   role admin|manager|editor|auditor|viewer|stakeholder)
groups            (id, name UNIQUE)
user_groups       (user_id, group_id)              -- N:N membership
asset_assignments (asset_id, user_id XOR group_id) -- the visibility cone
auth_tokens       (user_id, token_hash UNIQUE, purpose activation|reset,
                   expires_at, used_at)            -- one-time links (hash only)
```

- **User passwords** are hashed with **PBKDF2-HMAC-SHA256** (200k iterations,
  random salt) — see `auth.py`. This is separate from asset SSH passwords,
  which are encrypted with `encdec` (see below): user passwords only need to
  be *verified*, asset passwords must be *recovered* to open SSH sessions.
- The session token carries only `user_id`, expiry, issue time and a session id: **role and group
  membership are re-read from the DB on every request**, so a role change or
  group removal takes effect immediately (no stale JWT claims).
- The HMAC secret is auto-generated at `.vfa_auth_secret` (mode 600,
  gitignored) or supplied via the `VFA_AUTH_SECRET` env var.

---

## Security

- **User authentication** — mandatory login; PBKDF2-hashed passwords; signed HttpOnly session cookies; per-role authorization enforced **server-side on every endpoint** (the UI only hides what the role can't use)
- **No passwords over email** — onboarding and reset use one-time links (only the SHA-256 hash of the token is stored); opening the link doubles as email verification
- **Forced password change** — default admin, admin-set temporary passwords and expired rotations all force a change at next access; changing a password invalidates every previously issued session
- **Passwords at rest** — encrypted with AES-GCM using a secret prefix compiled into the `encdec` binary; never plaintext on disk
- **SSH host key** — `RejectPolicy` (no auto-accept)
- **simulate_auth: true** (default) — no SSH login performed during scanning
- **SSH health check** — real login only if the password is encrypted (`ENC:`); plaintext → automatic SSH FAIL
- **API password** — the `/api/assets/all` endpoint never exposes the password; returns only `has_password` (bool) and `password_encrypted` (bool)
- **Ticketing tokens** — `github_token` and `jira_api_token` are masked (`••••`) by `GET /api/settings`; the placeholder sent by the frontend preserves the stored value
- **Secrets scanning** — detected secret values (gitleaks/trufflehog/trivy) are never persisted in the finding: only the rule, path and non-sensitive metadata

---

## AI usage & EU AI Act (Regulation 2024/1689)

The application integrates general-purpose AI models for a small set of well-defined tasks. This section documents how AI is used, its limits, and the resulting classification under the EU AI Act — it also serves as the AI-literacy material required of deployers by **Art. 4** (in force since 2 Feb 2025).

### Where AI is used

| Function | Module | Purpose | Impact of an error |
|----------|--------|---------|--------------------|
| CVE risk summary | `cve.py · summarize_cves` | 2-sentence natural-language risk assessment shown in the scan console and audit page | Informational only — CVE list and counts come from OSV, not from the model |
| Affected-version extraction | `cve.py · extract_affected_version` | Extracts a version constraint (e.g. `<2.5.0`) from advisory free text | Output is validated by `_sanitize_constraint` (strict regex allow-list); an unparsable answer is discarded, never guessed |
| Product identification | `cve.py · extract_product_llm` | Identifies product/version from OSINT text when regex heuristics fail | Fallback path only; result is cross-checked against OSV before any CVE is attributed |
| Triage report | scan pipeline | Prioritization hints on scan results | Informational only |

Additionally, risk prioritization (`risk.py`) consumes **EPSS** scores — a third-party ML model published by FIRST.org — as one weighting factor alongside KEV, CVSS and asset context. The score is fetched via public API; no data about your assets is sent to FIRST (only CVE IDs).

### Model providers and data flow

- **Ollama (default)** — fully local inference; no data leaves your infrastructure.
- **Claude (Anthropic API)** — optional; prompts are sent to Anthropic's API. Prompts contain **only** product names, version strings and public CVE identifiers — never asset IPs, hostnames, credentials or personal data. The UI states this next to the API-key field.

### AI Act classification

- The system implements **no prohibited practice** (Art. 5).
- It does **not fall in any Annex III high-risk category**: it supports patch prioritization on IT assets and takes no decisions affecting natural persons (no biometrics, employment, credit, essential services, law enforcement).
- Operators of this app act as **deployers** of general-purpose AI models; the GPAI provider obligations (Art. 53 ff.) rest on the model providers.
- Resulting risk tier: **minimal/limited**. Applicable measures are transparency and AI literacy, both addressed below. No conformity assessment, CE marking or EU database registration is required.

### Transparency & human oversight (Art. 50 + good practice)

- Every AI-generated text in the UI carries an **AI-GENERATED badge** with a tooltip disclaimer (scan console summary, triage report, audit page summary).
- LLM-derived advisory extractions are tagged `[AI]` in the live scan log, including provider and model name.
- All AI output is **best-effort and advisory**: scan verdicts, CVE matching and SLA tracking never depend solely on a model answer. Treat summaries and triage hints as a starting point for human review, not as a decision.

### Operator (AI-literacy) notes

- LLM output can be wrong, incomplete or outdated relative to the model's training data. **Verify version constraints and risk statements against the linked CVE/OSV records before acting.**
- A model failure degrades gracefully: the app returns empty summaries rather than blocking scans (`Best-effort` philosophy throughout).
- Switching provider/model is a configuration change (`Settings → AI/LLM`); the model in use is always visible in the scan log (`[AI] invoking …`).

> This section is a technical self-assessment, not legal advice.

---

## Input examples

| Input | Identified product |
|-------|-----------------------|
| `Remote Code Execution in Python 3.10 via HTTP` | python 3.10 |
| `Buffer overflow affecting OpenSSH 8.4` | openssh 8.4 |
| `Critical vuln in nginx 1.21 HTTP/2 module` | nginx 1.21 |
| `Log4Shell — Apache Log4j 2.14.1` | log4j 2.14.1 |
| `Stack overflow in Notepad++ 7.8.1` | notepad++ 7.8.1 |
| `PuTTY 0.70 SSH host key vulnerability` | putty 0.70 |
