<p align="center">
  <img src="https://img.shields.io/badge/version-1.3.0-blue" alt="Version 1.3.0" />
  <img src="https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows&logoColor=white" alt="Platform: Windows x64" />
  <img src="https://img.shields.io/badge/Electron-35-47848F?logo=electron&logoColor=white" alt="Electron 35" />
  <img src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white" alt="Node.js 20+" />
  <img src="https://img.shields.io/badge/module%20system-ESM-F7DF1E?logo=javascript&logoColor=black" alt="ESM" />
  <img src="https://img.shields.io/badge/MCP-rea--agents-8A2BE2" alt="MCP: rea-agents" />
  <img src="https://img.shields.io/badge/tests-160%20automated-brightgreen" alt="160 automated tests" />
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT" />
</p>

<h1 align="center">REA Studio</h1>

<p align="center">
  <strong>A Windows desktop studio for reverse-engineering and feature analysis of PC and Android applications, with evidence-verified, LLM-assisted investigation.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> •
  <a href="#llm-backends">LLM Backends</a> •
  <a href="#supported-targets">Targets</a> •
  <a href="#key-features">Features</a> •
  <a href="#security--privacy">Security</a> •
  <a href="#development">Development</a> •
  <a href="#roadmap">Roadmap</a>
</p>

---

## Overview

REA Studio is an Electron-based workbench for analyzing how software works. It combines binary and package inspection, runtime process inspection, Android device tooling, and LLM assistance into a single project-oriented environment. Every conclusion is tied to recorded evidence, and a verification gate and claim conflict detection help keep analysis grounded.

REA Studio is built with:

- **Electron 35** for the desktop shell
- **Node.js 20+** running ESM modules (`node:sqlite`)
- **`rea-agents`** as its MCP (Model Context Protocol) agent layer
- **SQLite with FTS5** for persistent project storage

## Supported Targets

### PC

| Target | Analysis Approach |
|---|---|
| `.exe` / `.dll` | Static inspection and targeted decompilation |
| Electron apps (`app.asar` / JavaScript) | Archive extraction and JS source inspection |
| Unity `.NET` assemblies (`Assembly-CSharp.dll`) | Managed assembly analysis |
| Go / Rust / C / C++ binaries | Targeted Ghidra decompilation |
| Running processes | Live Windows process & window inspection |

### Android (via ADB)

- Package browser for installed applications
- Foreground app capture
- APK pull from connected USB debugging devices
- Unity IL2CPP, React Native Hermes, and DEX analysis
- JADX decompilation to Java and Smali

## Key Features

- **Investigation Plan & Module Sub-Chats**: Break large applications into a persistent 5–7 module checklist (automatically skipping excluded modules like billing/licensing); run each module in its own clean sub-chat tab one by one or via sequential **Autopilot**.
- **3-Tier Fast Deep Analysis (`PE < 1s → Rizin 3–8s → Targeted Ghidra`)**: Windows `.exe`/`.dll` targets open in milliseconds (sections, entropy/packing detection, Imports/Exports, strings, PE resources); one-click **Fast Deep Analysis** runs C-based **Rizin (`aa;aac`)** with persistent SHA-256 disk caching (instant on 2nd open) and falls back to `MAXMEM=6G` targeted Ghidra when needed.
- **Simple & Advanced UI Modes**: Opens in a calm, clutter-free **Simple** 2-column layout with a collapsible *Advanced Settings* drawer; switch to **Advanced** in one click for the full 3-column workbench (Code Basket, Evidence Ledger, Observations, Conflicts, Logs, Health).
- **Timeout-Proof Target Openers**: Large Electron (`app.asar`), `.NET`/Unity Managed, and Android APK targets gracefully fall back to fast local readers instead of failing on heavy static analysis timeouts.
- **Clean Room & Deep Modes**: Toggle between **Clean Room** (blocks source/decompile tools; relies strictly on observed UI, screenshots, and notes) and **Deep** (full binary/code inspection).
- **Rebuild Studio (`Study → Spec → Build`)**: Generate a structured `SPEC.md` from collected evidence and scaffold/build a clean original project using your connected coding CLI (`Claude Code`, `OpenCode`, `Codex`, `Gemini`).
- **Live Model Picker ("Fetch Models")**: Fetch available models live from `/v1/models` (OpenAI, OpenRouter, DeepSeek, Groq, Gemini, LM Studio, Ollama, Local Proxies) or `opencode models` and pick from a dropdown.
- **Persistent project store**: SQLite with FTS5 full-text search keeps every project, artifact, and note searchable across sessions.
- **Evidence verification gate**: Claims must be backed by recorded evidence before they are accepted.
- **Claim conflict detection**: Contradictory claims are flagged so they can be reviewed and resolved.
- **Observation notebook**: Capture structured observations and link them to findings.
- **Question tracker**: Track open investigation questions through to resolution.
- **Screenshot annotation and OCR**: Annotate captures and extract text with Tesseract OCR.
- **Code Basket export**: Collect snippets and findings into a single Markdown export.

## LLM Backends

REA Studio supports five categories of LLM backends:

| # | Backend | Examples | Notes |
|---|---|---|---|
| 1 | **Embedded Local GGUF** | Bundled `llama-server` | GPU-accelerated; VRAM is cleaned up automatically on exit |
| 2 | **Local OpenAI-Compatible Servers** | LM Studio, Ollama, `llama.cpp`, vLLM | Point REA Studio at a local `http://` endpoint |
| 3 | **Cloud OpenAI-Compatible APIs** | OpenAI, OpenRouter, DeepSeek, Groq, Google Gemini (OpenAI endpoint) | Built-in Provider Presets, `Authorization: Bearer` API key auth, and automatic `chat_template_kwargs` compatibility |
| 4 | **Local Subscription Proxies** | CLIProxyAPI, LiteLLM | Connected through External Server mode (`Local Proxy` preset) |
| 5 | **CLI & Subscription Engines** | OpenCode CLI, Claude Code CLI, Gemini CLI, Codex CLI | Native `CLI / Subscription` engine mode using your already signed-in local CLI tools with zero local VRAM overhead |

## Quick Start

### Option A: Prebuilt Windows x64 (Recommended)

1. Download the latest ZIP from the [GitHub Releases page](https://github.com/ahmetselmancloud/rea-studio/releases).
2. Extract the archive and run `REA Studio.exe`.

### Option B: From Source

Requirements: Windows 10/11 (x64), Node.js 20 or later, and Git.

```bash
git clone https://github.com/ahmetselmancloud/rea-studio.git
cd rea-studio
npm install
npm start
```

### Configuration

1. Copy the example settings template (or configure directly in the in-app **Settings** modal):

   ```bash
   copy config\user-settings.example.json config\user-settings.json
   ```

2. Edit `config/user-settings.json` to configure your LLM backend, optional Bearer API key, and external tool paths (ADB, Ghidra, JDK 21+, JADX MCP, Tesseract OCR).

> `config/user-settings.json` is gitignored and automatically excluded from packaged releases.

When running the packaged app, persistent data (chats, projects, evidence, exports) is stored in:

```text
%APPDATA%\REA Studio\workspace
```

## Commands

| Command | Description |
|---|---|
| `npm start` | Launch REA Studio in development mode |
| `npm test` | Run the automated unit and integration test suite |
| `npm run package` | Build the portable Windows x64 distributable in `release/` |
| `npm run shortcuts` | Create Windows Desktop, Start Menu, and Startup shortcuts |

## Security & Privacy

- **Local-only API keys**: API keys are stored only on your machine and are never committed or bundled.
- **Excluded from releases**: `config/user-settings.json` and `workspace/` are excluded from git and packaged builds.
- **Hardened Electron renderer**: Runs with `contextIsolation: true`, `nodeIntegration: false`, and `sandbox: true`.
- **SSRF protection**: The web evidence reader blocks redirect-based SSRF to loopback services.

## Roadmap

Planned features, priorities, and milestones are documented in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## License

REA Studio is released under the [MIT License](LICENSE).
