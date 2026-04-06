# 🛡️ POV AI: Autonomous Semantic SAST & Taint Analysis Engine

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Build: Enterprise Quality](https://img.shields.io/badge/Build-Enterprise_Quality-brightgreen.svg)]()
[![Detection: CVSS 10.0](https://img.shields.io/badge/Detection-CVSS_10.0-red.svg)]()
[![Stage: v1.1](https://img.shields.io/badge/Stage-v1.1-orange.svg)]()

**POV AI** is a state-of-the-art vulnerability scanning engine that transforms static code analysis (SAST) and dynamic testing (DAST) into a cognitive workflow. Unlike traditional regex-bound scanners, POV AI uses a **Semantic Universal Taint Tracking Engine** to comprehend data flow, reduce false positives to zero, and automatically patch vulnerabilities across multiple programming languages.

---

## 🧠 Evolutionary Features

### 1. AI-Driven Data Flow (Universal Taint Tracking)
 POV AI doesn't just look for restricted keywords. It actively traces **Source-to-Sink** data flows. When untrusted input (`req.query.name`) enters the application, the engine marks it as *Tainted* and tracks it across variables and functions until it safely dissipates or hits an execution *Sink* (like `res.send()` or `os.system()`).

### 2. Zero-False Positive Goal (Self-Improving Feedback Loop)
 Say goodbye to hours spent reviewing false alarms on system logs. POV AI utilizes a persistent mathematical memory loop (`fp_memory.json`). Once a legitimate log line or intentional architecture pattern is identified as a False Positive, its unique context hash is saved. **POV AI learns from the environment and never flags it again.**

### 3. Auto-Patching & Remediation
 POV AI doesn't just point out problems; it acts as a self-healing system. When critical code execution risks (like RCE or SQLi) are detected, the engine analyzes the surrounding AST (Abstract Syntax Tree), synthesizes an enterprise-grade secure wrapper, and delivers neutralized, ready-to-deploy code fixes completely automatically.

### 4. Multilingual Pattern Recognition
 Built with cross-language intelligence. Currently supporting high-fidelity detection for:
- **Node.js / JS**: Complete DOM and Node scope DOM-XSS, SSRF, RCE taint tracking.
- **Python**: Deep AST level OS Command Injection and Insecure Deserialization blocking.
- **PHP**: Superglobal SQL Injection flow detection.
- **C/C++**: Legacy buffer overflow pattern isolation.
- **Go**: Command injection tracking.

---

## 🛠️ Technology Stack

- **Core Intelligence Engine**: Python 3.10+ (FastAPI, AST Parsing, Custom Regex Synthesizers)
- **Frontend Architecture**: Next.js 15 (React 19, TypeScript, Tailwind CSS)
- **Memory & Storage**: SQLite, local JSON memory matrices
- **Parsing Pipelines**: Abstract Syntax Trees (AST) and dynamic cross-file bundling (JSZip)

---

## 🚦 Quick Start

### 1. Start the Environment
```bash
# Clone the repository
git clone https://github.com/ebubekirgulec/POV-AI-Enterprise.git
cd POV-AI-Enterprise

# Automatically install and launch
run.bat
```

> **Note**: The application features an administrative login layer. Refer to backend configuration scripts to unlock full sysadmin capabilities or start localized scans.

### 2. Upload & Scan
Navigate to the central dashboard. You can:
1. Paste code snippets directly into the **SAST Analyzer**.
2. Upload compressed `.zip` archives or full folders to invoke the **Deep Taint Engine** across complex structures.
3. Use the **DAST** tab to perform local active/passive endpoint probing.

---

## 📄 License & Legal
This engine is provided under the **MIT License**. POV AI is constructed for offensive/defensive research and enterprise system hardening. 

*Always secure explicit authorization before initiating Dynamic Application testing against external endpoints.*

---
*Developed by Ebubekir Güleç | Securing the Future with Semantic AI*
