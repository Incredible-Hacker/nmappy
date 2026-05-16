# 🗺️ Nmappy

> **Menu-driven Nmap Scanner for Beginners**  
> Select scan types, understand every flag, get AI-powered analysis.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Nmap](https://img.shields.io/badge/Powered%20by-Nmap-red?style=flat-square)
![Claude AI](https://img.shields.io/badge/AI-Claude%20Sonnet-orange?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## 🔥 The Problem

Every beginner (and even intermediate) security student hits the same wall:

```
# What you want to do:
"Scan all open ports and detect services on this IP"

# What you have to remember:
nmap -sV -sC -p- --open -T4 192.168.1.1
```

You forget flags. You Google it. You forget again.  
**Nmappy fixes this.**

After scanning, understanding the output is also hard - especially for beginners.

---

## ✨ What It Does

Nmappy provides:

1. **Pre-built scan profiles** - Select from 24+ scan types without memorizing flags
2. **Command explanation** - See what each flag does
3. **LLM-powered analysis** - Explains scan results in plain English
4. **Smart suggestions** - Get investigation recommendations after scanning
5. **Ethical warnings** - Reminders about authorization
6. **History tracking** - Save scan history for reference

---

## 🚀 Demo

```
nmap-whisperer > scan all ports and detect OS on 192.168.1.100

┌─ ⚡ Generated Command ──────────────────────────────────────┐
│  nmap -sV -O -p- 192.168.1.100                              │
└─────────────────────────────────────────────────────────────┘

── Flag Breakdown ────────────────────────────────────────────
  -sV          →  Detect service versions on open ports
  -O           →  Enable OS detection
  -p-          →  Scan all 65535 ports

── What This Does ────────────────────────────────────────────
  This performs a comprehensive scan that identifies every open
  port, the service running on each port, and attempts to
  fingerprint the operating system...

💡 Follow-up: Run -sC to also execute default NSE scripts
```

---

## ⚙️ Installation

### Requirements
- Python 3.8+
- Nmap installed (`sudo apt install nmap`)
- Anthropic API key (free tier works) → [Get one here](https://console.anthropic.com/)

### Setup

```bash
# Clone the repo
git clone https://github.com/incrediblehacker/nmap-whisperer
cd nmap-whisperer

# Install dependencies
pip install -r requirements.txt

# Set your API key
export ANTHROPIC_API_KEY=your_key_here

# Run it
python nmap_whisperer.py
```

---

## 💬 Example Queries

| What you type | What it generates |
|---|---|
| `scan all open ports on 10.0.0.1` | `nmap -p- --open 10.0.0.1` |
| `find all devices on my network` | `nmap -sn 192.168.1.0/24` |
| `stealthy scan on 10.10.10.5` | `nmap -sS -T2 10.10.10.5` |
| `check if SSH is open on this host` | `nmap -p 22 <target>` |
| `detect web servers on my LAN` | `nmap -p 80,443,8080 --open 192.168.0.0/24` |
| `full aggressive scan` | `nmap -A -T4 <target>` |

---

## 🛠️ Commands

| Command | Action |
|---|---|
| `examples` | Show example queries |
| `clear` | Clear the terminal |
| `quit` / `exit` | Exit the tool |

---

## ⚠️ Legal Disclaimer

> This tool is intended for **authorized penetration testing and educational purposes only**.  
> Always ensure you have **explicit permission** before scanning any network or system.  
> Unauthorized scanning is illegal and unethical. The author is not responsible for misuse.

---

## 🧠 How It Works

```
User selects scan type from menu
       ↓
Menu generates nmap command (no LLM needed)
       ↓
Nmap executes scan, output captured
       ↓
(Optional) LLM analyzes results:
  - Explains findings in plain English
  - Identifies security risks
  - Suggests investigation steps
       ↓
Rich terminal UI renders everything cleanly
```

---

## 📁 Project Structure

```
nmap-whisperer/
├── nmap_whisperer.py   # Main CLI tool
├── requirements.txt    # Dependencies
└── README.md           # This file
```

---

## 🤝 Contributing

Pull requests welcome. Ideas for improvement:
- [ ] Save scan history to a log file
- [ ] Export results to HTML report
- [ ] Add common scan presets/profiles
- [ ] Support multiple targets at once

---

## 👤 Author

**Faizan Ali** ([@incrediblehacker](https://github.com/incrediblehacker)) — Cybersecurity student | Forensics | Ethical Hacking  
📸 Instagram: [@incrediblehacker](https://instagram.com) | 🐙 GitHub: [incrediblehacker](https://github.com/incrediblehacker)

---

*Made for beginners. Trusted by learners. Built for the curious.* 🔍
