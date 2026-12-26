# Muse PC Link

<p align="center">
  <img src="assets/logo-transparent.png" alt="Muse PC Link logo" width="180">
</p>

<p align="center">
  <a href="https://github.com/htvinh10102003/muse-pc-link/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/htvinh10102003/muse-pc-link"></a>
  <a href="https://github.com/htvinh10102003/muse-pc-link/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/htvinh10102003/muse-pc-link/total"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/htvinh10102003/muse-pc-link"></a>
  <a href="https://github.com/htvinh10102003/muse-pc-link/actions/workflows/build.yml"><img alt="Build status" src="https://github.com/htvinh10102003/muse-pc-link/actions/workflows/build.yml/badge.svg"></a>
</p>

<p align="center"><strong>English</strong> · <a href="README.md">Tiếng Việt</a></p>

**Muse PC Link** by Vinh Studio lets *your own* AI assistant operate *your own* Windows PC — open apps, click and type, manage files, run shell commands and background jobs — over your private, encrypted [Tailscale](https://tailscale.com) network. No port is ever opened to your LAN or the Internet.

The protocol is open: any AI agent with a terminal that sits in the same tailnet and receives a session code from you can connect through the bundled bridge (`bridge/muse_pc.py`, Python 3, standard library only) or the MCP adapter (`bridge/mcp_server.py`). That includes Muse, Claude Code/Desktop, Codex, Gemini CLI/Antigravity, Cursor/Windsurf and OpenClaw-style agents. Plain web chat (ChatGPT/Gemini/Claude in a browser) has no terminal and cannot connect.

> **Screenshots:** real screenshots and a demo GIF are being prepared. Until then, this page intentionally shows only the project logo — no mockups.

## How it works

1. Install Muse PC Link on the Windows PC and sign in to Tailscale (the app guides you; it can install Tailscale for you with one UAC prompt).
2. Click **Copy session code + instructions** and paste the result to your AI. The copied text contains a one-time `muse-pc://...` session code plus a public link the AI reads itself — you never have to send documentation files.
3. The AI connects over Tailscale, proves it holds the session secret, and works under the permission policy enforced on your PC. A banner on screen always shows that the PC is being controlled.

Session codes expire after **15 minutes** unused and open exactly **one** session. Sessions end on the kill switch (`Ctrl+Alt+Shift+Esc`), screen lock, sleep, or 60 minutes of inactivity.

## Features

- **Text-first screen understanding** — a compact UI Automation tree with element ids, snapshot diffs on the same screen (only changed lines are sent), local OCR, and cropped/multi-monitor screenshots only when needed. This keeps token use far below screenshot-every-step tools for structured apps.
- **Full control** — window focus, click/type/hotkey/scroll, guarded action sequences, clipboard paste with restore, app launch.
- **Files** — list/read (chunked, up to 1 MB per chunk)/write/patch with `.bak` backup, fast `file-search` by glob, date and content, Excel peek helper, and on-PC PDF/DOCX text extraction.
- **Shell and background jobs** — synchronous shell plus `job-start/status/cancel` for long tasks (up to 30 minutes per job, 4 concurrent).
- **Macros** — save, run, export and import repeatable action sequences, with preview before import.
- **Multiple machines** — name targets (e.g. home/office) and address every command to a specific PC; every confirmation names the target machine.
- **MCP adapter** — 6 compact tools (`observe`, `interact`, `file_ops`, `shell`, `macro`, `machines`) for Claude Desktop, Cursor and VS Code.
- **In-app updates** — the app checks GitHub Releases at most once a day and shows an **Update now** button. Only when you click does it download the installer, verify its SHA-256 against the published `checksums.txt`, back up your config/macros, install silently per-user and restart. A failed check keeps the old version and never runs the file.
- **Session history** — an in-app view of past commands (time, method, status — never parameters or content).

## Safety model

Permissions are enforced by the agent on your PC, not by the AI's goodwill:

- **Allowed automatically:** observing, GUI control, launching/closing apps, non-overwriting file work, ordinary shell, clipboard write.
- **Confirmation required first:** deleting or overwriting files, emptying the recycle bin, payments/orders/transactions, uninstalling software, shutdown/restart, sign-out, reading the clipboard. If you are at the PC, an on-screen popup asks you to approve or reject; otherwise the AI must ask in chat. Money/delete-looking buttons are detected and escalated automatically.
- **Always denied:** typing into password fields; reading Credential Manager, browser cookies/password stores, `.ssh`, `.aws`, `.gnupg`, `*.kdbx`, `.env` files, or the app's own keys/logs; disabling Defender/firewall/UAC/Tailscale; modifying the agent, its policy or its audit log; obfuscated encoded commands; persistence via Run keys, scheduled tasks or services.
- **Leak guard on reads:** API keys, JWTs, card numbers (Luhn-checked, so order/barcode numbers are not masked by mistake) and contextual OTPs are redacted with typed labels like `[REDACTED:API_KEY]` in snapshots, trees, OCR, clipboard and file reads. Password-manager windows return a masked placeholder instead of content.
- **Optional session limits:** restrict a session to one folder and/or make it read-only, chosen before the session code is created and enforced by the agent.
- **You stay in control:** touching mouse/keyboard pauses the AI for about 5 seconds; `Ctrl+Alt+Shift+Esc`, the tray menu or `Win+L` ends the session instantly. Every command is written to a hash-chained, append-only audit log on your PC before and after it runs.

Honest limit: an agent granted "do everything + shell" cannot be fully sandboxed against a malicious instruction or a compromised controller. The confirmation policy, session codes, banner, kill switch and audit log are the control layers — treat a session code like a key to your PC and only send it to your own AI.

## Install

1. Download `MusePCLink-Setup-<version>.exe` (per-user installer, no admin needed) or `MusePCLink-win-x64.zip` from the [latest release](https://github.com/htvinh10102003/muse-pc-link/releases/latest).
2. Run it. Requirements: Windows 10 or 11, 64-bit. .NET is bundled.
3. Follow the at-most-3-screen setup: Tailscale sign-in (skipped if already connected), copy the session code to your AI, done. The app then lives in the system tray.

Each user must use **their own** Tailscale account/tailnet and their own AI. Do not share a personal tailnet with people whose machines you do not want on your private network.

## How it compares

| | Muse PC Link | Built-in computer use (e.g. Claude Desktop) |
| :--- | :--- | :--- |
| Works with | Any AI agent with a terminal / MCP | One vendor's assistant |
| Screen understanding | UI tree + snapshot diffs first, screenshots as fallback | Screenshot every step |
| Token use | Low for structured apps; higher when screenshots are needed | Steady screenshot cost per step |
| Safety controls | Session codes, confirmations, folder/read-only scope, banner, kill switch, audit log | Vendor-managed, fewer local controls |
| Multiple PCs | Yes, named targets | One machine |
| Visual/canvas tasks | Weaker — falls back to screenshots | Stronger native vision loop |
| Price / license | Free, MIT open source | Part of a paid subscription |
| Maturity | Young project, unsigned installer (see FAQ) | Polished, signed, officially supported |

## FAQ

**Windows SmartScreen says "Windows protected your PC". Is it safe?**
The installer is not code-signed yet, so SmartScreen warns on first run. Click **More info → Run anyway** only if you downloaded it from this repository's releases. You can verify the download against `checksums.txt` (SHA-256) attached to every release; in-app updates do this check automatically before running anything.

**Why is it unsigned?**
We applied to the SignPath Foundation free code-signing program for open-source projects. The application was not approved yet because the project is new and does not yet show enough public signals (stars, forks, external articles/discussions, sustained activity). We plan to reapply as the project gains visibility — which is one reason stars, issues and write-ups genuinely help. See [SIGNING.md](SIGNING.md).

**Does it work without Tailscale?**
No. The agent only listens on the PC's Tailscale address (`100.64.0.0/10`, port `47631`). That is a deliberate safety choice: nothing is exposed to your LAN or the Internet.

**Can the AI use my PC while I am away?**
Only inside a session you started: copy a session code before you leave, or have someone at home unlock the PC and send you a fresh code. The agent never unlocks your PC by itself.

**Where is the AI-side documentation?**
[HUONG-DAN-CHO-AI.md](HUONG-DAN-CHO-AI.md) (Vietnamese, for all AIs), [HUONG-DAN-CHO-MUSE.md](HUONG-DAN-CHO-MUSE.md) (Muse specifics) and [SPEC.md](SPEC.md) (open protocol specification).

## Build from source

Requires the .NET 8 SDK. On Windows (or Linux with `EnableWindowsTargeting`):

```powershell
dotnet build agent/MusePcLink.csproj -c Release
dotnet run --project tests/MusePcAgent.Tests.csproj -c Release
python bridge/muse_pc.py selftest
dotnet publish agent/MusePcLink.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o dist/app
```

CI (`.github/workflows/build.yml`) builds the agent, runs core tests plus Bridge/MCP selftests, and packages the single-file build with the Inno Setup installer; pushing a `v*` tag publishes a release with the zip, installer and `checksums.txt`.

## Support the project

Muse PC Link is free and MIT-licensed. If it is useful to you:

- **Star this repository** and share it — public visibility is exactly what the SignPath Foundation asked for before granting free code signing.
- **Open an issue** with bugs, questions or the apps/workflows you use it with; real-world reports shape the roadmap.
- Optionally, buy Vinh Studio a coffee via the QR code inside the app (footer of the main window) — entirely voluntary, unlocks nothing.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Vinh Studio.

---

*Muse PC Link — by Vinh Studio*
