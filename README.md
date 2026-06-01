

---

# 🛡️ SOC Nexus: Local AI Linux Log Triage Engine

[![Python 3.x](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Framework: MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red.svg)](https://attack.mitre.org/)

An enterprise-grade, multi-threaded Linux log triage engine and SOC L1 assistant powered entirely by local Large Language Models (LLMs). 

## 📖 Overview & Philosophy

As a cybersecurity student transitioning from foundational network engineering into active threat detection, I wanted to move beyond theoretical concepts and build a functional, privacy-first detection pipeline. 

Initially, I set out to prove that a local LLM could analyze Linux `auth.log` files. However, building the Minimum Viable Product (MVP) exposed a critical reality of Security Operations Centers (SOCs): **data ingestion operates at the speed of RAM, while local AI inference operates at the speed of the CPU.** Feeding raw, unfiltered telemetry directly into an LLM immediately resulted in thread locks, API timeouts, and massive queue backlogs.

This repository represents the engineered solution. 

Instead of a simple script, I architected a non-blocking, multi-threaded pipeline. It uses a decoupled YAML rule engine to filter noise, a SQLite database with Write-Ahead Logging (WAL) for thread-safe state management, and a Regex-normalized inference cache to protect the CPU during Advanced Persistent Threat (APT) bursts. It bridges the gap between traditional Regex-based SIEM ingestion and next-generation AI triage—without sending a single byte of sensitive log data to the cloud.

## 🚀 Architecture & Features

- **Zero-Latency Ingestion Pipeline:** Decouples file monitoring (`watchdog`) from AI processing using Python `threading` and `queue`. The telemetry stream never blocks, ensuring 100% log capture even under heavy attack loads.
- **Regex-Normalized Inference Cache:** Prevents LLM CPU exhaustion. By dynamically stripping ephemeral attributes (like dynamic PIDs and random source ports) from the logs before caching, repeated attacks from the same IP are triaged instantly via memory lookups.
- **Sigma-Style Detection-as-Code:** Detection logic is entirely decoupled from the Python engine. Threats are defined in `detection_rules.yaml` using strict Regular Expressions and are mapped directly to the **MITRE ATT&CK Framework**.
- **Thread-Safe Persistent Storage:** Utilizes a local SQLite database with `PRAGMA journal_mode=WAL;` enabled. This allows simultaneous, concurrent reads (for UI metric generation) and writes (from the background AI worker thread).
- **Persistent Split-Screen TUI:** Abandons standard terminal scrolling for a fixed, split-screen User Interface built with `rich.layout`. Features a live telemetry stream, dynamic pre-triage loading states, and an active incident assessment panel.
- **Automated Threat Reporting:** An independent `Jinja2` reporting engine connects to the DB to generate clean, daily Markdown executive summaries of all critical escalations.

## 🧠 Technical Learnings

Building this pipeline provided hands-on experience with challenges rarely covered in standard coursework:
1. **Concurrency Management:** Identifying and resolving "silent thread deaths" caused by database locks and API timeouts.
2. **Prompt Engineering for Security:** Constraining the local LLM (Phi-3) with strict formatting rules to prevent prompt leakage and enforce highly technical, concise L1 assessments.
3. **Data Simulation:** Developing an APT simulator that generates realistic background noise (CRON jobs, legitimate sudo usage) alongside targeted attacks to accurately test the Regex filters.

## 🛠️ Technology Stack

- **Core Engine:** Python 3 (Threading, Queue, Regex)
- **Local AI Engine:** [Ollama](https://ollama.com/) running Microsoft's `phi3`
- **Event Monitoring:** `watchdog`
- **Database Layer:** SQLite3 (WAL Mode & Indexed)
- **Dashboard UI:** `rich` (Live, Layout, Panel, Table)
- **Reporting Layer:** `Jinja2`

## ⚙️ Quick Start

**Prerequisites:** You must have [Ollama](https://ollama.com/) installed and the `phi3` model active on your machine (`ollama run phi3`).

**1. Clone & Setup**
```bash
git clone [https://github.com/Shiva-destroyer/Linux-Log-AI-Triage.git](https://github.com/Shiva-destroyer/Linux-Log-AI-Triage.git)
cd Linux-Log-AI-Triage
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

```

**2. Start the APT Simulation**
Open a terminal and launch the log generator. This script simulates an Advanced Persistent Threat, generating realistic `CRON` noise and periodic targeted attacks into a dummy log file.

```bash
python src/log_generator.py

```

**3. Launch the SOC Dashboard**
Open a second, maximized terminal and launch the engine. The script will automatically initialize the database schema on its first run.

```bash
python src/log_monitor.py

```

**4. Generate Executive Reports**
Run the reporting engine at any time to generate a Markdown summary of the day's telemetry in the `reports/` directory.

```bash
python src/reporter.py

```

## 📬 Let's Connect

I am constantly exploring the intersection of network defense, machine learning, and workflow automation. If you have feedback on this architecture, want to discuss local LLM optimization, or just want to network, feel free to reach out.

* **Professional Network:** [Connect with me on LinkedIn](https://www.linkedin.com/in/sai-srujan-murthy-bb6801322/?locale=https)
* **Direct Contact:** [Email Me](saisrujanmurthy@gmail.com)

```
