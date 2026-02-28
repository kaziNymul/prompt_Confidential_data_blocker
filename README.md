<h1 align="center">🛡️ Copilot PII Guard</h1>

<p align="center">
  <strong>Blocks confidential data from reaching GitHub Copilot — automatically, silently, instantly.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/VS_Code-1.95+-blue?logo=visualstudiocode" alt="VS Code 1.95+" />
  <img src="https://img.shields.io/badge/TypeScript-5.3-blue?logo=typescript" alt="TypeScript" />
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License" />
  <img src="https://img.shields.io/badge/PII_Patterns-50+-red" alt="50+ Patterns" />
  <img src="https://img.shields.io/badge/GDPR-Article_9-purple" alt="GDPR Art. 9" />
  <img src="https://img.shields.io/badge/Zero_Config-✓-orange" alt="Zero Config" />
  <img src="https://img.shields.io/badge/No_Proxy-✓-brightgreen" alt="No Proxy" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-green" alt="Zero Dependencies" />
</p>

<p align="center">
  <a href="#-install--forget">Install</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-what-it-detects">Detection</a> •
  <a href="#-visual-warnings">Warnings</a> •
  <a href="#-enforcement-modes">Modes</a> •
  <a href="#-configuration">Config</a> •
  <a href="#-commands">Commands</a>
</p>

---

## 🎯 What It Does

**Copilot PII Guard** is a VS Code extension that acts as an invisible security barrier between your editor and GitHub Copilot. It scans **every** outbound interaction — inline completions, Chat, Agent mode, Edit mode, `@workspace` queries — for confidential data **before it leaves your machine**.

```
⛔ PII Guard: Blocked SSN (***-**-6789) from reaching Copilot
⚠️ PII Guard: Redacted 2 email addresses from Copilot context
⛔ WARNING: This file contains confidential data — DO NOT share with Copilot
```

> **Think of it as an antivirus for your AI prompts.** Always on, always scanning, zero dependencies, zero config, zero proxy conflicts.

### Why Not a Proxy?

Unlike other solutions, Copilot PII Guard **does not** inject a local HTTP proxy or modify your `http.proxy` settings. This means:
- ✅ **Works with CNTLM, Squid, Zscaler, and all corporate proxies** out of the box
- ✅ **No SSL/TLS interception** — your connections stay secure
- ✅ **No port conflicts** — nothing listens on localhost
- ✅ **Zero runtime dependencies** — pure VS Code API, no `http-proxy`, no Node modules

All interception happens through **native VS Code extension APIs** that sit between you and Copilot.

---

## ⚡ Install & Forget

```
1. Install the extension
2. That's it. There is no step 3.
```

| What happens | When |
|---|---|
| Extension activates | Every VS Code launch (`onStartupFinished`) |
| All 50+ detection patterns loaded | Blocking mode ON by default |
| Full workspace scanned for PII | Auto-generates `.copilotignore` |
| ⛔ Modal warning shown | If any files contain confidential data |
| 🔴 Red banner appears | On every file containing PII |
| First-run notification shown | Once, then never again |

**You don't need to:** run any command, open any settings, click any button, configure any API key, restart VS Code, or read any documentation.

---

## 🏗️ Architecture

```mermaid
flowchart TD
    subgraph IDE["🖥️ VS Code IDE"]
        A["👨‍💻 Developer Activity"]
        B["📝 Active Files & Tabs"]
        C["💬 Chat / Agent / Edit"]
        D["⌨️ Inline Completions"]
        E["📟 Terminal Output"]
        F["🔎 @workspace Queries"]
    end

    subgraph GUARD["🛡️ Copilot PII Guard Extension"]
        direction TB
        subgraph INTERCEPT["Interception Layers"]
            G["💬 Chat Participant\nAPI Guard"]
            H["⌨️ Inline Completion\nProvider Guard"]
            I["📟 Terminal\nMonitor"]
            J["📄 Document\nScanner"]
            FA["🛡️ .copilotignore\nAuto-Manager"]
            LM["🧠 Language Model\nTool (Agent)"]
        end

        subgraph VISUAL["Visual Warnings"]
            BAN["🔴 Red Editor Banner\n⛔ DO NOT SHARE"]
            MOD["⚠️ Modal Repo Warning\nOn Workspace Open"]
            DEC["📝 Inline Decorations\n& Code Highlights"]
        end

        subgraph SCAN["Detection Engine"]
            K["📋 PII Patterns\nSSN · Credit Card · Email"]
            L["🔑 Secret Patterns\nAWS · GitHub · Stripe"]
            M["🇪🇺 GDPR Keywords\nHealth · Biometric"]
            N["📊 Entropy Detection\nShannon > 4.5"]
            O["📁 File Type Rules\n.env · .pem · .key"]
        end

        subgraph DECISION["Decision Engine"]
            P{"Mode?"}
            Q["🚫 BLOCK"]
            R["✏️ REDACT"]
            S["⚠️ WARN"]
        end
    end

    subgraph COPILOT["☁️ GitHub Copilot"]
        X["Copilot API"]
    end

    A --> B & C & D & E
    B --> J
    C --> G
    D --> H
    E --> I
    F --> FA

    J --> BAN & DEC
    G & H & I & J & LM --> SCAN
    FA -->|"Blocks PII files"| COPILOT

    K & L & M & N & O --> P
    P -->|"Block"| Q
    P -->|"Redact"| R
    P -->|"Warn"| S
    R -->|"Clean Only"| COPILOT
    S -->|"Pass"| COPILOT
```

### Six Protection Layers

The extension uses **six independent methods** to ensure complete coverage — no proxy needed:

| # | Layer | What It Covers | How It Works |
|---|---|---|---|
| 1 | 💬 **Chat Participant** | Chat, Agent, Edit modes | VS Code Chat API scans prompts and attached file references |
| 2 | ⌨️ **Inline Guard** | Code completions | `InlineCompletionItemProvider` pre-scans document context window |
| 3 | 📄 **Document Scanner** | Open files in real-time | `onDidChangeTextDocument` maintains live PII map of all open files |
| 4 | 📟 **Terminal Monitor** | Terminal output (Agent mode) | `onDidWriteTerminalData` scans output before Copilot reads it |
| 5 | 🛡️ **.copilotignore** | `@workspace` / `@copilot` file reads | Auto-generated blocklist prevents PII files from being indexed |
| 6 | 🧠 **Language Model Tool** | Agent mode file access | Tool API lets Copilot check files for PII before reading them |

### Detection Pipeline

```mermaid
flowchart LR
    subgraph INPUT["📥 Input Sources"]
        A["Chat Prompt"]
        B["File Context"]
        C["Inline Code"]
        D["Terminal"]
        E["@workspace"]
    end

    subgraph PRECHECK["🛡️ Pre-Flight"]
        CI[".copilotignore\nAuto-Blocklist"]
        LT["LM Tool\nAgent Check"]
    end

    subgraph DETECT["🔍 Detection"]
        F["Regex Matching"]
        G["Keyword Search"]
        H["Entropy Analysis"]
        I["File Type Check"]
    end

    subgraph TYPES["📊 50+ Patterns"]
        J["12 PII"]
        K["20+ Secrets"]
        L["8 GDPR"]
        M["6 File Rules"]
    end

    subgraph ACTION["⚡ Action"]
        N["🚫 Block"]
        O["✏️ Redact"]
        P["⚠️ Warn"]
    end

    subgraph ALERT["🔔 Alert"]
        BN["🔴 Banner"]
        MD["⚠️ Dialog"]
        DC["📝 Marks"]
        SB["🛡️ Status"]
    end

    E --> CI
    CI -->|"Blocked"| N
    A & B & C & D --> F & G & H & I
    B --> LT
    LT -->|"PII Found"| N
    F --> J & K
    G --> L
    H --> K
    I --> M
    J & K & L & M --> N & O & P
    N & O & P --> BN & MD & DC & SB
```

---

## 🚨 Visual Warnings

### 🔴 Red Editor Banner

When you open **any file** containing PII or secrets, a prominent **red warning bar** appears at the top:

```
 ⛔ WARNING: This file contains confidential data (PII/Secrets). Do NOT share with Copilot via #file or copy-paste.   🛡️ Protected by PII Guard
```

Hovering over the banner shows the full list of detected issues with severity, type, and masked preview.

### ⚠️ Modal Repository Warning

When you open a workspace/repository, the extension scans **every file** in the background. If confidential data is found, a **modal warning dialog** appears that you must acknowledge:

```
⛔ PII Guard: 3 file(s) in this repository contain confidential data!

These files have been blocked from @workspace indexing via .copilotignore,
but you must NOT share them with Copilot via #file: or copy-paste.

Files with PII:
  • fake-user-data.ts
  • .env
  • config/secrets.json

[View in Output]  [Understood]
```

### 📝 Inline Code Decorations

Lines containing PII get inline highlights and gutter marks:

```
const ssn = "123-45-6789";  ⛔ Secret/PII — BLOCKED from Copilot
const email = "a@b.com";    ⚠️ PII detected — will be redacted from Copilot context
```

### 🛡️ Auto-generated `.copilotignore`

The extension automatically creates and maintains a `.copilotignore` file in your workspace root. This is the **official way** to prevent GitHub Copilot from indexing files via `@workspace`:

```gitignore
# === Auto-generated by Copilot PII Guard ===
# These files contain PII/secrets and are excluded from Copilot context.
fake-user-data.ts
.env
config/secrets.json
# === End auto-generated ===

# Add your own exclusions below:
```

---

## 🔍 What It Detects

### 📋 Personal Identifiable Information (PII)

| Pattern | Example | Severity |
|---|---|---|
| Social Security Number | `123-45-6789` | 🔴 Critical |
| Credit Card (Visa) | `4111111111111111` | 🔴 Critical |
| Credit Card (Mastercard) | `5500000000000004` | 🔴 Critical |
| Credit Card (Amex) | `340000000000009` | 🔴 Critical |
| Credit Card (Discover) | `6011000000000004` | 🔴 Critical |
| Email Address | `john.doe@company.com` | 🟡 Medium |
| Phone (US) | `(555) 123-4567` | 🟡 Medium |
| Phone (International) | `+44 20 7946 0958` | 🟡 Medium |
| Date of Birth | `DOB: 01/15/1990` | 🟠 High |
| Passport Number | `AB1234567` | 🟠 High |
| Driver's License | `D12345678` | 🟠 High |
| IPv4 Address | `192.168.1.100` | 🟢 Low |
| IBAN | `GB29NWBK60161331926819` | 🟠 High |

### 🔑 Secrets & Credentials

| Pattern | Example | Severity |
|---|---|---|
| AWS Access Key | `AKIAIOSFODNN7EXAMPLE` | 🔴 Critical |
| AWS Secret Key | *(context-aware detection)* | 🔴 Critical |
| GitHub PAT | `ghp_xxxxxxxxxxxxxxxxxxxx` | 🔴 Critical |
| GitHub Fine-grained PAT | `github_pat_xxxxxxxxx...` | 🔴 Critical |
| GitHub OAuth/App Token | `gho_*` / `ghu_*` / `ghs_*` | 🔴 Critical |
| Google API Key | `AIzaSy...` | 🔴 Critical |
| Azure Storage Key | *(86-char base64 + `==`)* | 🔴 Critical |
| Stripe Secret Key | `sk_live_*` / `sk_test_*` | 🔴 Critical |
| JSON Web Token (JWT) | `eyJhbG...eyJzdW...` | 🟠 High |
| Private Key Header | `-----BEGIN RSA PRIVATE KEY-----` | 🔴 Critical |
| Password Assignment | `password = "s3cr3t!"` | 🟠 High |
| Connection String | `postgres://user:pass@host/db` | 🔴 Critical |
| Slack Token | `xoxb-*` | 🔴 Critical |
| Slack Webhook | `https://hooks.slack.com/...` | 🟠 High |
| SendGrid API Key | `SG.xxxxx.xxxxx` | 🔴 Critical |
| Twilio Account SID | `AC...` | 🟠 High |
| OpenAI API Key | `sk-...T3BlbkFJ...` | 🔴 Critical |
| **High Entropy Strings** | *(Shannon entropy > 4.5, len > 20)* | 🟡 Medium |

### 🇪🇺 GDPR Article 9 — Special Categories

| Category | Keywords Detected |
|---|---|
| 🏥 Health Data | `diagnosis`, `prescription`, `patient`, `medication`, `blood type`, `HIV`, `cancer`, `diabetes` |
| 🧬 Biometric Data | `fingerprint`, `retina scan`, `facial recognition`, `voiceprint`, `DNA`, `genetic data` |
| 🌍 Racial/Ethnic Origin | `racial origin`, `ethnic origin`, `ethnicity` |
| 🏛️ Political Opinions | `political opinion`, `political party`, `party membership` |
| ⛪ Religious Beliefs | `religious belief`, `philosophical belief` |
| 🏭 Trade Union | `trade union`, `union membership`, `labor union` |
| 🏳️‍🌈 Sexual Orientation | `sexual orientation`, `gender identity` |
| ⚖️ Criminal Records | `criminal record`, `criminal conviction`, `felony`, `misdemeanor` |

### 📁 Sensitive File Types (Auto-blocked)

Files that are **never** sent as Copilot context:

```
.env / .env.*            → Environment variables (always secrets)
.pem / .key / .p12 / .pfx → Certificate & key files
id_rsa / id_ed25519      → SSH private keys
.npmrc / .pypirc         → Package manager auth
credentials / secrets.json / vault.json
terraform.tfvars / *.auto.tfvars
```

---

## 🚦 Enforcement Modes

| Mode | Icon | Behavior | Use Case |
|---|---|---|---|
| **Block** *(default)* | 🚫 | Rejects the entire request; returns empty to Copilot | Production / high-security environments |
| **Redact** | ✏️ | Replaces PII with `[REDACTED-*]` placeholders, forwards clean request | Get AI help without exposing data |
| **Warn** | ⚠️ | Allows through with notification + audit log | Testing phase before enforcement |

### Redaction Examples

```
"My SSN is 123-45-6789"          → "My SSN is [REDACTED-SSN]"
"password: s3cr3t!Pass"          → "password: [REDACTED-SECRET]"
"john@company.com"               → "[REDACTED-EMAIL]"
"AKIAIOSFODNN7EXAMPLE"           → "[REDACTED-AWS-KEY]"
"postgres://user:pass@db/mydb"   → "[REDACTED-CONNECTION-STRING]"
```

---

## 🖥️ User Interface

### Status Bar
A small shield icon in the status bar — the **only** persistent UI:
```
🛡️ PII Guard          → Green: all clear, no blocks
🛡️ PII Guard: 5       → Yellow: 5 items blocked/redacted today
```

### Notifications
Non-modal, non-blocking alerts for individual detections:
```
⛔ PII Guard: Blocked request containing SSN (***-**-6789)
   [View Details] [Configure] [Dismiss]

⚠️ PII Guard: Redacted 2 email addresses from Copilot context
   [View Log] [Dismiss]
```

### Sidebar Dashboard
Real-time audit dashboard with:
- Today's stats (blocked / redacted / warned / scans)
- All-time stats
- Violation breakdown by type
- Recent events timeline
- Export as JSON or CSV

---

## ⌨️ Commands

| Command | Description |
|---|---|
| `PII Guard: Toggle Protection` | Enable / disable the guard |
| `PII Guard: Show Dashboard` | Open the audit dashboard sidebar |
| `PII Guard: Scan Current File` | Manually scan the active file for PII |
| `PII Guard: Export Audit Log` | Export violations as JSON or CSV |
| `PII Guard: Clear Statistics` | Reset all counters and audit log |

---

## ⚙️ Configuration

All settings under `copilotPiiGuard.*` — **everything works out of the box with no configuration**.

<details>
<summary><strong>View all settings</strong></summary>

| Setting | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enable/disable PII Guard |
| `mode` | enum | `"block"` | `block` / `redact` / `warn` |
| `scanInlineCompletions` | boolean | `true` | Scan inline code completion context |
| `scanChatPrompts` | boolean | `true` | Scan Chat/Agent/Edit prompts |
| `scanFileContext` | boolean | `true` | Scan files sent as Copilot context |
| `scanTerminalOutput` | boolean | `true` | Scan terminal output (Agent mode) |
| `blockedFilePatterns` | array | `[".env*", "*.pem", ...]` | Glob patterns for blocked files |
| `excludePatterns` | array | `[]` | Pattern names to skip (e.g., `"email"`) |
| `customPatterns` | array | `[]` | Custom regex: `[{name, pattern, severity}]` |
| `gdprDetection` | boolean | `true` | GDPR Article 9 keyword detection |
| `entropyDetection` | boolean | `true` | High-entropy string detection |
| `auditLog.enabled` | boolean | `true` | Write violations to log file |
| `auditLog.path` | string | `""` | Custom log file path |
| `splunk.enabled` | boolean | `false` | Forward to Splunk HEC |
| `splunk.url` | string | `""` | Splunk HEC endpoint URL |
| `splunk.token` | string | `""` | Splunk HEC auth token |
| `notifications.showBlocked` | boolean | `true` | Show block notifications |
| `notifications.showRedacted` | boolean | `true` | Show redaction notifications |

</details>

### Custom Pattern Example

```json
{
  "copilotPiiGuard.customPatterns": [
    {
      "name": "internal_employee_id",
      "pattern": "EMP-[0-9]{6}",
      "severity": "high"
    },
    {
      "name": "internal_project_code",
      "pattern": "PROJ-[A-Z]{3}-[0-9]{4}",
      "severity": "medium"
    }
  ]
}
```

---

## 🔒 Security Design

| Principle | Implementation |
|---|---|
| **No proxy** | Does not modify `http.proxy` — zero conflicts with CNTLM, Squid, Zscaler |
| **Zero dependencies** | Pure VS Code API — no npm runtime packages |
| **No PII in logs** | Only masked previews logged (e.g., `***-**-6789`) |
| **No network calls** | All detection is pure local regex / keyword matching |
| **No TLS interception** | Doesn't touch encrypted connections |
| **Clean uninstall** | Removes auto-generated `.copilotignore` entries on disable |
| **Works with any proxy** | CNTLM, corporate proxies, VPNs — all unaffected |
| **Low latency** | Target < 50ms per scan |
| **Silent operation** | Only warns when PII is found — never blocks your workflow |

---

## 🏗️ Project Structure

```
copilot-pii-guard/
├── src/
│   ├── extension.ts                      # Entry point — zero-config auto-start
│   ├── scanner/
│   │   ├── confidential-scanner.ts       # Main scanner (combines all detectors)
│   │   ├── pii-patterns.ts              # 12 PII regex patterns
│   │   ├── secret-patterns.ts           # 20+ credential/secret patterns
│   │   ├── gdpr-keywords.ts             # 8 GDPR Art. 9 categories
│   │   ├── entropy-detector.ts          # Shannon entropy checker
│   │   ├── file-type-rules.ts           # Sensitive file type detection
│   │   └── redactor.ts                  # Redaction & masking logic
│   ├── vscode/
│   │   ├── chat-participant.ts          # Chat/Agent mode guard + LM Tool
│   │   ├── inline-completion-guard.ts   # Inline completion scanner
│   │   ├── document-scanner.ts          # Real-time file PII tracking
│   │   ├── terminal-monitor.ts          # Terminal output scanning
│   │   ├── workspace-scanner.ts         # Full workspace PII scanner
│   │   ├── copilotignore-manager.ts     # Auto .copilotignore management
│   │   ├── pii-banner.ts               # Red editor banner + modal warning
│   │   ├── status-bar.ts               # Status bar UI
│   │   ├── notifications.ts            # Notification manager
│   │   ├── code-decorations.ts         # Editor PII highlights
│   │   ├── dashboard-webview.ts         # Sidebar audit dashboard
│   │   └── commands.ts                  # VS Code commands
│   └── audit/
│       ├── audit-logger.ts              # JSONL file logging + stats
│       ├── splunk-forwarder.ts          # Splunk HEC integration
│       └── violation-record.ts          # Data model
├── docs/
│   ├── architecture.mmd                 # Architecture diagram (Mermaid)
│   └── detection-pipeline.mmd           # Detection flow diagram (Mermaid)
├── resources/
│   └── shield.svg                       # Extension icon
├── package.json                          # Extension manifest
├── tsconfig.json                        # TypeScript config
├── LICENSE                              # MIT License
└── README.md                            # This file
```

---

## 🛠️ Building from Source

```bash
# Clone & install
git clone <repository-url>
cd copilot-pii-guard
npm install

# Compile
npm run compile

# Watch mode (for development)
npm run watch

# Package as .vsix
npx @vscode/vsce package --allow-missing-repository

# Install locally
code --install-extension copilot-pii-guard-1.0.0.vsix
```

---

## 🧪 Testing

```bash
# Run scanner engine test (15 test cases)
node dist/manual-test.js

# Press F5 in VS Code to launch Extension Development Host
# Open any file with PII — you should see the red banner
```

### Test Scenarios

| # | Test | Expected |
|---|---|---|
| 1 | Open file with SSN/credit card | 🔴 Red banner at top of editor |
| 2 | Open a workspace with PII files | ⚠️ Modal warning dialog |
| 3 | Check workspace root | `.copilotignore` auto-generated with PII files |
| 4 | Type SSN into Copilot Chat | ⛔ Chat Participant BLOCKS |
| 5 | Open `.env` file | File context BLOCKED from Copilot |
| 6 | Type hardcoded AWS key in code | Inline completion guard detects |
| 7 | Agent mode reads terminal with connection string | ⛔ Terminal Monitor BLOCKS |
| 8 | Ask `@workspace` about PII file | 🛡️ File excluded via `.copilotignore` |
| 9 | Clean code prompt | ✅ Passes through normally |
| 10 | Redact mode with SSN | SSN replaced with `[REDACTED-SSN]`, rest passes |
| 11 | Custom regex pattern | Detected correctly |
| 12 | Export audit log | JSON/CSV file generated |

---

## 📊 Comparison

| Feature | Copilot PII Guard | GitHub Content Exclusions | Stacklok CodeGate | GitLeaks |
|---|---|---|---|---|
| **No proxy required** | ✅ | N/A | ❌ (Docker proxy) | N/A |
| **Content-aware scanning** | ✅ | ❌ (path-based only) | ✅ | ✅ |
| **Native VS Code extension** | ✅ | N/A | ❌ (Docker) | ❌ (CLI) |
| **All Copilot modes** | ✅ | Partial | ✅ | ❌ |
| **Real-time editor warnings** | ✅ | ❌ | ❌ | ❌ (git history) |
| **Zero config** | ✅ | ❌ | ❌ | ❌ |
| **Zero dependencies** | ✅ | N/A | ❌ | ❌ |
| **GDPR Art. 9 keywords** | ✅ | ❌ | ❌ | ❌ |
| **Entropy detection** | ✅ | ❌ | ✅ | ✅ |
| **Visual file warnings** | ✅ (banner + decorations) | ❌ | ❌ | ❌ |
| **Auto .copilotignore** | ✅ | ❌ | ❌ | ❌ |
| **Audit dashboard** | ✅ | ❌ | ✅ | ❌ |
| **Splunk integration** | ✅ | ❌ | ❌ | ❌ |
| **Corporate proxy safe** | ✅ | ✅ | ❌ | ✅ |

---

## ❓ FAQ

<details>
<summary><strong>Does it work with CNTLM / corporate proxies?</strong></summary>

**Yes.** Copilot PII Guard does **not** use a proxy and never modifies `http.proxy`. It works entirely through VS Code extension APIs. Your CNTLM, Squid, Zscaler, or any corporate proxy setup is completely unaffected.
</details>

<details>
<summary><strong>Does it slow down Copilot?</strong></summary>

No noticeable impact. Each scan runs in < 50ms. The scanner uses compiled regex patterns and avoids any I/O during scanning.
</details>

<details>
<summary><strong>Can Copilot still read my PII files via `#file:`?</strong></summary>

Unfortunately, VS Code does not provide an API to intercept `#file:` references in Copilot Chat. However, the extension will:
1. Show a **red warning banner** at the top of any PII file you open
2. Show a **modal dialog** when you open a repo with PII files
3. Add the file to `.copilotignore` (blocks `@workspace` access)
4. Show inline decorations marking exactly which lines contain PII

These visual warnings make it very clear that a file should not be shared.
</details>

<details>
<summary><strong>What happens when I uninstall?</strong></summary>

Clean uninstall. The auto-generated section of `.copilotignore` is removed (any manually-added rules are preserved). No settings are left behind.
</details>

<details>
<summary><strong>Does it send any data to the cloud?</strong></summary>

**No.** All scanning happens locally using regex and keyword matching. Zero network calls are made by the extension. The only optional network feature is Splunk HEC forwarding, which is disabled by default and must be explicitly configured.
</details>

---

## 📜 License

MIT © 2025

---

<p align="center">
  <strong>Install once. Forget forever. Stay protected.</strong><br/>
  <sub>🛡️ Your data never leaves your machine. No proxy. No dependencies. Just protection.</sub>
</p>
