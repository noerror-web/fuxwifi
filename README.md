<p align="center">
  <img src="assets/banner.svg" alt="FuxWiFi v2 — same WPS craft, rebuilt for modern Android" width="100%">
</p>

<p align="center">
  <a href="https://github.com/noerror-web/fuxwifi"><img alt="GitHub repo" src="https://img.shields.io/badge/GitHub-noerror--web%2Ffuxwifi-0B0F14?logo=github"></a>
  <img alt="Python 3.10–3.14" src="https://img.shields.io/badge/Python-3.10%E2%80%933.14-B8F04A?logo=python&logoColor=0B0F14">
  <img alt="No runtime dependencies" src="https://img.shields.io/badge/runtime%20deps-none-B8F04A">
  <img alt="License GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-56D9E8">
  <img alt="Status v2.0.0" src="https://img.shields.io/badge/status-v2.0.0%20·%20source%20%2B%20tests-6E7F76">
</p>

<h3 align="center">A fast, auditable WPS audit toolkit for rooted Android and Termux.</h3>

<p align="center">
  FuxWiFi is the ground-up rewrite of <a href="https://github.com/msrofficial/WiFuX">WiFuX</a>:
  plain Python source, resumable sessions, modern Android handling, and an honest account of what
  actually got faster.
</p>

> [!WARNING]
> **Authorised testing only.** FuxWiFi is built for security audits of wireless networks you own
> or have explicit written permission to test. Unauthorised access to networks is illegal in most
> countries. You are responsible for how you use it.

> [!NOTE]
> **Project status — v2.0.0 source published.** The plain-source package, CLI, menu, SQLite
> sessions, reports, doctor, safe updater, Termux installer and 52 unit tests are in this
> repository. The test suite passes on Python 3.10–3.14. Real-device WPS exchanges still need
> hardware verification; see [Verified vs planned](#verified-vs-planned). Nothing in this README
> is presented as hardware-verified until it is marked **Verified**.

---

## Why rewrite WiFuX?

The original WiFuX worked, but it carried technical debt that got in the way of using modern phones:

| Problem in original WiFuX | FuxWiFi v2 direction |
|---|---|
| `main.py` and `w1.py` shipped as obfuscated `marshal`/`zlib` bytecode | 100% readable Python source, reviewable before you run it |
| Payloads only loaded on Python **3.14**, failed on 3.11–3.13 | Supported on Python **3.10–3.14** |
| Called `os.abort()` when a debugger or tracer was attached | Normal errors, no anti-debug aborts |
| No `LICENSE`, while `w1.py` derives from OneShot | Clear GPL-3.0-or-later licence and upstream credits |
| Empty `requirements.txt` that installers still pip-installed | No third-party runtime dependencies |
| `fix.sh` uninstalled `tsu` and installed system-wide `sudo` | Works with whatever root manager you already use: `su`, `tsu` or `sudo` |
| `wifux update` ran `git reset --hard HEAD` | Safe updater: download, verify, stage, atomic swap, rollback on failure |
| No saved progress, no reports, no tests | Resumable SQLite sessions, multi-format reports, unit tests and CI |

A static audit of the original obfuscated payloads (decoded without executing them) found no
credential exfiltration or unrelated network activity — the rewrite is about maintainability,
trust, and modern-device support, not about removing malware.

---

## What “faster on newer phones” honestly means

Newer phones do not make the WPS protocol itself run more attempts per second. The online PIN space
is fixed: **10,000 first-half probes** plus at most **1,000 second-half attempts** once the first
half is confirmed. Every attempt still waits for the access point’s radio round-trip, and many APs
rate-limit or lock WPS.

What a faster phone and a better implementation *do* improve:

- **Lower overhead around each exchange** — event-driven parsing of `wpa_supplicant` debug output
  instead of polling loops and repeated process spawns.
- **Less radio disruption** — one scan trigger, cached PIN math, fewer Wi-Fi toggle cycles on
  Android 10–16, and optionally keeping the interface idle instead of restarting it.
- **No wasted work after interruptions** — attempts are saved to SQLite so a killed Termux session
  resumes where it stopped instead of starting over.
- **Smarter targeting** — OUI/model heuristics and a Pixie score rank likely targets first, so you
  spend airtime where it is most likely to pay off.
- **Pixie Dust is still AP-dependent** — when the router exposes weak randomness, the offline
  recovery is nearly instant on any phone; when it does not, no amount of CPU helps.

So v2 is materially leaner and more reliable, not magically faster over the air.

---

## Features

| Capability | What it does | Status |
|---|---|---|
| Plain-source core | Auditable Python package, no bytecode obfuscation | Implemented |
| Python 3.10–3.14 | Runs on current and older Termux Python builds | Verified by unit tests on 3.10–3.14 |
| Root-manager agnostic | Detects and uses `su`, `tsu` or `sudo`; never uninstalls tools | Implemented |
| Modern Android support | Detects Android API 29–36 (Android 10–16), SoC vendor and Wi-Fi control path | Implemented; hardware-tested only where noted |
| Scanning & ranking | `iw` scan with WPS parsing, signal stability analysis and heuristic Pixie score | Implemented |
| Pixie Dust | M1/M2 capture through a private `wpa_supplicant`, solved with `pixiewps` | Implemented; real APs vary |
| Resumable PIN bruteforce | First-half sweep → second-half sweep with periodic SQLite checkpoints | Implemented |
| PBC & auto audit | Push-button connect attempts and a ranked automated pass | Implemented |
| Reports | HTML, JSON, CSV, Markdown and text reports from local history | Implemented |
| Doctor | One command that checks root, tools, interface, rfkill and chipset readiness | Implemented |
| Safe updater | Version check plus verified, atomic update with rollback | Implemented |
| Legacy flags | Common WiFuX flags keep working with clear warnings for retired ones | Implemented |
| Interactive menu | Numbered menu for phone-friendly use on Termux | Implemented |

### Installation on Termux

```bash
git clone https://github.com/noerror-web/fuxwifi.git
cd fuxwifi
bash scripts/install.sh
```

The installer adds only missing Termux packages (`python`, `iw`, and the optional
`wpa-supplicant`/`pixiewps` from `root-repo`), copies the package to
`$PREFIX/share/fuxwifi`, and creates `$PREFIX/bin/fuxwifi`. It keeps your existing root manager
(`su`, `tsu` or `sudo`) and never installs a system-wide sudo. Use `--no-deps` to skip package
installation.

### CLI usage

```text
fuxwifi menu                          # numbered interactive menu
fuxwifi doctor                        # check environment and readiness
fuxwifi scan --wps-only --sort score  # scan and rank WPS targets
fuxwifi pixie --bssid AA:BB:CC:DD:EE:FF
fuxwifi bruteforce --bssid AA:BB:CC:DD:EE:FF
fuxwifi auto --dry-run                # show the ranked audit plan
fuxwifi sessions                      # list saved sessions
fuxwifi sessions resume AA:BB:CC:DD:EE:FF
fuxwifi results                       # view recovered credentials
fuxwifi report --format html          # write a report
fuxwifi update --check                # check for a newer version
fuxwifi update --apply                # verified, atomic update from main
```

Legacy WiFuX invocations continue to work, for example:

```text
fuxwifi -b AA:BB:CC:DD:EE:FF -K
```

Retired flags (`--loop`, `--recurring-delay`, custom vendor-list files) print a clear notice
instead of silently doing something different.

---

## Modern Android: what support means in practice

Android 10–16 (API 29–36) changed how Wi-Fi is managed: vendor HALs, Wi-Fi Aware, stricter SELinux
rules, and different behaviour when `wpa_supplicant` competes with the system supplicant. Newer
phones also ship very different Wi-Fi chipsets. FuxWiFi v2 is designed around those realities:

- **Root is required** for raw `nl80211` access, `iw` scans and starting a private `wpa_supplicant`.
  Non-rooted devices are not supported for WPS exchanges.
- **Root managers:** Magisk, KernelSU, APatch, and classic `su`/`tsu` setups are detected; no
  install script removes your root tools or installs system-wide `sudo`.
- **SoC-aware planning:** the doctor and scan commands identify Qualcomm, Google Tensor, Samsung
  Exynos, MediaTek, Unisoc and HiSilicon Kirin families and surface chipset-specific guidance.
- **Driver honesty:** WPS over `nl80211` depends on the vendor driver. MediaTek, Unisoc and some
  Kirin devices commonly expose different or missing WPS controls. Where that happens, FuxWiFi
  reports the limitation clearly instead of pretending the attack ran. `--mtk-wifi` handling for
  MediaTek's `/dev/wmtWifi` path is available but **must be verified per device**.
- **Android Wi-Fi coexistence:** while a private supplicant owns the interface, the system Wi-Fi
  must usually be paused. FuxWiFi temporarily disables and then restores Android Wi-Fi state, and
  lets you opt out with `--no-wifi-toggle`.
- **No app-store distribution:** this is a root/Termux CLI tool, not a Play Store app, so it does
  not request Android runtime permissions or ship a store bundle.

### Verified vs planned

| Item | State |
|---|---|
| Repository `noerror-web/fuxwifi` created | **Verified** |
| README and rewrite plan published | **Verified** |
| Static audit of the original WiFuX payloads | **Verified** earlier (no exfiltration found) |
| v2 source, installer and CLI | **Verified** by unit tests and clean-prefix installer run |
| Unit tests on Python 3.10–3.14 | **Verified** on 3.10, 3.11, 3.12, 3.13 and 3.14 (52 tests each) |
| Real-device WPS exchange on Android 10–16 hardware | Not verified — requires Termux + root + a lab AP |
| Main-branch CI run on Python 3.10–3.14 | Workflow added; first run happens after push |

---

## Architecture

```mermaid
flowchart TD
    CLI["cli.py — commands, legacy flags"] --> MENU["menu.py — interactive menu"]
    CLI --> CFG["config.py — paths & runtime settings"]
    CLI --> ENG["wps/engine.py — orchestration"]

    ENG --> ENV["environment.py — root, tools, interfaces, Wi-Fi control"]
    ENG --> SCAN["wps/scanner.py — iw scan & signal analysis"]
    ENG --> SUP["wps/supplicant.py — private wpa_supplicant + debug parser"]
    ENG --> PIX["wps/pixie.py — pixiewps invocation"]
    ENG --> PINS["wps/pins.py — PIN math & algorithms"]
    ENG --> ROUTES["wps/routes.py — OUI & heuristic scoring"]

    ENG --> DB["storage.py — SQLite sessions, targets, results"]
    DB --> REP["reports.py — HTML / JSON / CSV / MD / TXT"]
    CLI --> DOC["doctor — readiness checks"]
    CLI --> UPD["update.py — safe verified updater"]
```

**Design decisions**

- **Navigation structure:** one `fuxwifi` command with focused subcommands plus a numbered menu for
  phone use. Legacy WiFuX flags are routed through a compatibility parser.
- **Offline strategy:** targets, results, sessions and events live in a local SQLite database under
  `~/.fuxwifi/` (mode `0600`). WPS itself is entirely local; the only network call is the explicit
  GitHub update check.
- **Native module versus pure language:** pure Python with no Python package dependencies. Hardware
  access goes through existing Termux binaries (`iw`, `wpa_supplicant`, `pixiewps`, `ip`, `rfkill`).
- **Permission prompts and store compliance:** root access is granted by the user’s root manager.
  No runtime Android permissions and no store listing; distributed as source and GitHub releases.
- **Release channel and update policy:** GitHub `main` and tagged releases, installed via the
  Termux script; updates are opt-in (`fuxwifi update --check` / `--apply`), verified before an
  atomic swap, and never rewrite a git checkout.

---

## Project layout

```text
fuxwifi/
├── README.md
├── LICENSE                  # GPL-3.0-or-later
├── pyproject.toml
├── assets/
│   └── banner.svg
├── scripts/
│   └── install.sh           # Termux installer (no system-wide sudo, keeps tsu)
├── fuxwifi/
│   ├── cli.py               # subcommands + legacy flag compatibility
│   ├── menu.py              # interactive menu
│   ├── config.py            # paths and runtime configuration
│   ├── environment.py       # root, tools, interfaces, Wi-Fi / rfkill / MTK control
│   ├── storage.py           # SQLite history and resumable sessions
│   ├── reports.py           # HTML, JSON, CSV, Markdown, text reports
│   ├── update.py            # safe verified updater
│   └── wps/
│       ├── scanner.py       # scan, WPS parsing, signal analysis
│       ├── supplicant.py    # private wpa_supplicant control + debug parser
│       ├── pixie.py         # pixiewps data and invocation
│       ├── pins.py          # checksum, algorithms, candidate generation
│       ├── routes.py        # OUI hints and heuristic ranking
│       └── engine.py        # scan / pixie / bruteforce / pbc / auto flows
└── tests/                   # stdlib unittest suite, parser fixtures
```

---

## Requirements

- Android 10+ (API 29+) with **root** (Magisk, KernelSU, APatch or `su`/`tsu`)
- Termux with Python 3.10–3.14
- Wireless interface exposed through `nl80211` with `iw`
- `wpa_supplicant` (with WPS support compiled in) and, for Pixie Dust, `pixiewps`
- A lab access point or a network you are explicitly authorised to test

The installer installs only what is missing in Termux and prints instructions if a package is
unavailable; it does not uninstall your existing root tools.

---

## Roadmap

- [x] **Milestone 0** — review original WiFuX, static audit of obfuscated payloads
- [x] **Milestone 1** — create `noerror-web/fuxwifi`, write README, banner and rewrite plan
- [x] **Milestone 2** — publish the plain-source Python 3.10–3.14 core, CLI, menu and scanner
- [x] **Milestone 3** — supplicant control, Pixie Dust, resumable bruteforce, PBC and auto audit
- [x] **Milestone 4** — SQLite history, reports, doctor, safe updater and Termux installer
- [x] **Milestone 5** — unit test suite on Python 3.10–3.14, CI checks and parser fixtures
- [ ] **Milestone 6** — hardware test notes from the maintainer’s device, first tagged release

---

## Credits and licence

FuxWiFi v2 is based on the ideas of the original
[WiFuX](https://github.com/msrofficial/WiFuX) project and the WPS research ecosystem it builds on,
including OneShot, `pixiewps` and `wpa_supplicant`. Those projects deserve credit for the original
PIN algorithms and WPS techniques.

FuxWiFi v2 is licensed under the **GNU General Public License v3.0 or later**
(`GPL-3.0-or-later`). See [LICENSE](LICENSE).
