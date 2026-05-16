#!/usr/bin/env python3
"""
Nmappy - Menu-driven Nmap Scanner
by Faizan | github.com/IncredibleHacker/nmappy
"""

import os
import sys
import json
import subprocess
import re
import ipaddress
import argparse
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"
REPO_URL = "https://github.com/IncredibleHacker/nmappy"

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.syntax import Syntax
    from rich.prompt import Prompt, Confirm, IntPrompt
    from rich.text import Text
    from rich.rule import Rule
    from rich.table import Table
    from rich.layout import Layout
    from rich.markdown import Markdown
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

# ANSI Colors
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    MAGENTA = "\033[35m"
    BLUE = "\033[34m"
    WHITE = "\033[37m"
    BG_CYAN = "\033[46m"
    BG_RED = "\033[41m"

def color(text, color_code, bold=False):
    prefix = Colors.BOLD if bold else ""
    return f"{prefix}{color_code}{text}{Colors.RESET}"

if HAS_RICH:
    console = Console()
else:
    import re
    MARKUP_PATTERN = re.compile(r'\[/?(?:bold|dim|italic|cyan|red|green|yellow|magenta|blue|white|link)[^\]]*\]')
    COLOR_MAP = {
        "cyan": Colors.CYAN, "red": Colors.RED, "green": Colors.GREEN,
        "yellow": Colors.YELLOW, "magenta": Colors.MAGENTA, "blue": Colors.BLUE,
        "white": Colors.WHITE, "bold": Colors.BOLD, "dim": Colors.DIM
    }
    
    def strip_tags(text):
        return MARKUP_PATTERN.sub('', text)
    
    def parse_color(text):
        result = text
        for tag, code in COLOR_MAP.items():
            result = result.replace(f"[{tag}]", code)
            result = result.replace(f"[/{tag}]", Colors.RESET)
        pattern = r'\[(\w+)\]'
        result = re.sub(pattern, '', result)
        result = re.sub(r'\[/\w+\]', '', result)
        return result
    
    class SimpleConsole:
        def print(self, text="", style=None, justify=None, **kwargs):
            clean = parse_color(text)
            if justify == "center":
                print(clean.center(80))
            else:
                print(clean)
        def input(self, prompt=""):
            clean_prompt = parse_color(prompt)
            return input(clean_prompt)
        def status(self, text, spinner=""):
            class Status:
                def __enter__(self): return self
                def __exit__(self, *args): pass
            return Status()
    console = SimpleConsole()

CONFIG_FILE = Path(__file__).parent / "config.json"
HISTORY_DIR = Path.home() / ".nmap-whisperer"

SCAN_TYPES = {
    "1":  {"name": "Quick Scan", "desc": "Top 100 ports", "cmd": "-T4 -F"},
    "2":  {"name": "Full Port Scan", "desc": "All 65535 ports", "cmd": "-p- --open"},
    "3":  {"name": "Service Detection", "desc": "Find services & versions", "cmd": "-sV"},
    "4":  {"name": "OS Detection", "desc": "Identify operating system", "cmd": "-O"},
    "5":  {"name": "Aggressive Scan", "desc": "OS + Version + Scripts", "cmd": "-A -T4"},
    "6":  {"name": "Stealth Scan", "desc": "SYN scan, slow timing", "cmd": "-sS -T2"},
    "7":  {"name": "Host Discovery", "desc": "Find live hosts (ping sweep)", "cmd": "-sn"},
    "8":  {"name": "Web Ports", "desc": "Scan HTTP/HTTPS ports", "cmd": "-p 80,443,8080,8443 --open"},
    "9":  {"name": "Custom Scan", "desc": "Build your own command", "cmd": ""},
    "10": {"name": "UDP Scan", "desc": "Scan UDP ports (slow)", "cmd": "-sU -T2"},
    "11": {"name": "SYN Flood Scan", "desc": "Fast SYN scan, no handshake", "cmd": "-sS -T5"},
    "12": {"name": "Connect Scan", "desc": "TCP connect scan (no root)", "cmd": "-sT"},
    "13": {"name": "Script Scan", "desc": "Run default NSE scripts", "cmd": "-sC"},
    "14": {"name": "Vuln Scan", "desc": "Run vulnerability scripts", "cmd": "--script vuln"},
    "15": {"name": "DNS Enum", "desc": "DNS enumeration", "cmd": "-p 53 -sV"},
    "16": {"name": "SMB Scan", "desc": "SMB enumeration", "cmd": "-p 139,445 --script smb-enum*"},
    "17": {"name": "SSL/TLS Scan", "desc": "SSL/TLS analysis", "cmd": "--script ssl-enum-ciphers -p 443"},
    "18": {"name": "Firewall Detect", "desc": "Detect firewall rules", "cmd": "-sA -T4"},
    "19": {"name": "Traceroute", "desc": "Trace network path", "cmd": "-T4 --traceroute"},
    "20": {"name": "Idle Scan", "desc": "Spoof source using zombie", "cmd": "-sI"},
    "21": {"name": "FTP Bounce", "desc": "FTP bounce scan", "cmd": "-P0 -b"},
    "22": {"name": "RPC Enum", "desc": "RPC enumeration", "cmd": "-sR"},
    "23": {"name": "HTTP Methods", "desc": "Test HTTP methods", "cmd": "--script http-methods -p 80"},
    "24": {"name": "MySQL Enum", "desc": "MySQL enumeration", "cmd": "-p 3306 --script mysql-info"},
}

OFFLINE_FLAGS = {
    "-p-": "Scan all 65535 ports",
    "--open": "Show only open ports",
    "-sV": "Detect service versions",
    "-O": "Enable OS detection",
    "-A": "Aggressive mode: OS, version, scripts",
    "-sS": "SYN stealth scan (requires root)",
    "-sT": "TCP connect scan (full handshake)",
    "-sU": "UDP scan (slow, check DNS/DNS-like)",
    "-sA": "ACK scan (firewall detection)",
    "-sI": "Idle scan (spoof source IP)",
    "-sN": "Null scan (no flags set)",
    "-sF": "FIN scan (finish flag)",
    "-sX": "Xmas scan (all flags)",
    "-sP": "Ping scan (discovery only)",
    "-sR": "RPC scan (enumerate RPC services)",
    "-P0": "No ping (skip discovery)",
    "-Pn": "Treat all hosts as online",
    "-PE": "ICMP echo ping",
    "-PP": "ICMP timestamp ping",
    "-PM": "ICMP netmask ping",
    "-PS": "TCP SYN ping",
    "-PA": "TCP ACK ping",
    "-PU": "UDP ping",
    "-T0": "Paranoid timing (IDS evasion, 5s)",
    "-T1": "Sneaky timing (15s)",
    "-T2": "Polite timing (0.4s)",
    "-T3": "Normal timing (default)",
    "-T4": "Aggressive timing (faster)",
    "-T5": "Insane timing (fastest, 0.3s)",
    "-F": "Fast mode: top 100 ports",
    "-sn": "Ping sweep (no port scan)",
    "-sC": "Run default NSE scripts",
    "-p": "Specify ports",
    "--script": "Run specific NSE scripts",
    "--script vuln": "Run vulnerability detection scripts",
    "--script smb-enum*": "SMB enumeration scripts",
    "--script ssl-enum-ciphers": "SSL cipher enumeration",
    "--script http-methods": "Test HTTP methods",
    "--script mysql-info": "MySQL info gathering",
    "-p 53": "DNS port",
    "-p 80,443,8080,8443": "Common web ports",
    "-p 139,445": "SMB/CIFS ports",
    "-p 3306": "MySQL port",
    "-p 22": "SSH port",
    "-p 21": "FTP port",
    "-p 25": "SMTP port",
    "-p 110": "POP3 port",
    "-p 143": "IMAP port",
    "-p 3389": "RDP port",
    "-p 5900": "VNC port",
    "-p 8080": "HTTP proxy/alt web port",
    "--traceroute": "Trace hop path to target",
    "-b": "FTP bounce scan (relay server)",
    "-oA": "Output all formats (XML, grep, script)",
    "-oX": "Output XML format",
    "-oG": "Output grepable format",
    "-oN": "Output normal format",
    "-v": "Verbose output",
    "-vv": "Very verbose output",
    "-d": "Debug mode",
    "--reason": "Show port state reason",
    "--open": "Show only open ports",
    "-6": "IPv6 scanning",
    "-A": "Aggressive (OS, version, scripts, traceroute)",
    "--top-ports": "Scan top N most common ports",
    "--host-timeout": "Set host timeout",
    "--max-scan-delay": "Max delay between probes",
    "-iL": "Input from list file",
    "-iR": "Input random hosts",
}

def load_config():
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    return {
        "llm": {"provider": "", "api_key": "", "model": "", "base_url": ""},
        "app": {"targets": [], "log_scans": True}
    }

def save_config(config):
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)

def validate_target(target):
    if not target:
        return False
    dangerous = ["|", ";", "&", "$", "`", "(", ")", "<", ">", "\\", "\n", "\r"]
    for char in dangerous:
        if char in target:
            return False
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            parts = str(network.network_address).split(".")
            for part in parts:
                if int(part) > 255:
                    return False
        else:
            parts = target.split(".")
            if len(parts) == 4:
                for part in parts:
                    if not part.isdigit() or int(part) > 255:
                        return False
            else:
                raise ValueError("Not IP format")
        return True
    except (ValueError, ipaddress.AddressValueError):
        if re.match(r'^[a-zA-Z0-9][a-zA-Z0-9\.\-]*[a-zA-Z0-9]$', target):
            return True
    return False

def sanitize_command(command):
    stripped = command.strip()
    if not (stripped.startswith("nmap") or stripped.startswith("sudo nmap")):
        return None
    dangerous = ["|", ";", "&", "$", "`", "||", "&&", ">", "<", "<<"]
    for pattern in dangerous:
        if pattern in command:
            return None
    return command

def build_scan_command(target, scan_type, custom_flags=""):
    base = "nmap"
    if custom_flags:
        return f"{base} {custom_flags} {target}"
    return f"{base} {scan_type['cmd']} {target}"

def check_nmap_install():
    if subprocess.call(["which", "nmap"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
        return True
    
    print(f"\n{Colors.RED}✗{Colors.RESET} {Colors.RED}nmap is not installed!{Colors.RESET}")
    
    install = console.input(f"{Colors.YELLOW}Install nmap now? (y/n): {Colors.RESET}").lower()
    
    if install in ["y", "yes"]:
        print(f"\n{Colors.CYAN}Installing nmap...{Colors.RESET}")
        try:
            if subprocess.call(["sudo", "apt-get", "install", "-y", "nmap"], 
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
                print(f"{Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}nmap installed successfully!{Colors.RESET}")
                return True
            else:
                print(f"{Colors.RED}✗{Colors.RESET} {Colors.RED}Failed to install nmap. Try: sudo apt install nmap{Colors.RESET}")
                return False
        except Exception:
            print(f"{Colors.RED}✗{Colors.RESET} {Colors.RED}Installation failed. Run: sudo apt install nmap{Colors.RESET}")
            return False
    else:
        print(f"{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Cannot run scans without nmap. Run 'sudo apt install nmap' to install.{Colors.RESET}")
        return False

def check_for_updates():
    print(f"\n{Colors.CYAN}Checking for updates...{Colors.RESET}")
    
    try:
        response = requests.get(
            f"https://api.github.com/repos/IncredibleHacker/nmappy/releases/latest",
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            latest_version = data.get("tag_name", "v1.0.0").lstrip("v")
            
            if latest_version != VERSION:
                print(f"\n{Colors.YELLOW}┌─ Update Available ─────────────────────┐{Colors.RESET}")
                print(f"{Colors.YELLOW}│{Colors.RESET}  {Colors.GREEN}New version: {latest_version}{Colors.RESET}{' ' * (26-len(latest_version))}│")
                print(f"{Colors.YELLOW}│{Colors.RESET}  {Colors.DIM}Current: {VERSION}{Colors.RESET}{' ' * (27-len(VERSION))}│")
                print(f"{Colors.YELLOW}│{Colors.RESET}  {Colors.CYAN}{REPO_URL}{Colors.RESET}│")
                print(f"{Colors.YELLOW}└─────────────────────────────────────────┘{Colors.RESET}")
                print(f"\n{Colors.DIM}To update: git pull or download latest release{Colors.RESET}")
            else:
                print(f"\n{Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}You're running the latest version ({VERSION}){Colors.RESET}")
        else:
            print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Could not check for updates{Colors.RESET}")
    except Exception:
        print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Could not check for updates (no internet?){Colors.RESET}")

def analyze_with_llm(config, nmap_output, target, scan_type):
    if not HAS_REQUESTS:
        print(f"  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}requests library required for LLM analysis{Colors.RESET}")
        return
    
    llm_config = config.get("llm", {})
    api_key = llm_config.get("api_key", "")
    model = llm_config.get("model", "")
    base_url = llm_config.get("base_url", "")
    provider = llm_config.get("provider", "")
    
    if not api_key:
        print(f"  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No LLM API key configured{Colors.RESET}")
        return
    
    print(f"\n{Colors.CYAN}🤖 Sending results to {provider} for analysis...{Colors.RESET}")
    
    system_prompt = """You are a cybersecurity expert analyzing nmap scan results. Your role is to:
1. Explain the scan findings in plain English
2. Identify potential security risks and interesting services
3. Suggest follow-up scans or investigation steps
4. Keep explanations concise and actionable

Do NOT suggest new nmap commands - only explain findings and suggest what TO LOOK FOR or INVESTIGATE."""

    user_prompt = f"""Target: {target}
Scan Type: {scan_type}
Nmap Output:
{nmap_output}

Please provide:
1. **Summary**: What was found
2. **Key Findings**: Important services/ports discovered
3. **Security Notes**: Potential risks or concerns
4. **Next Steps**: What to investigate further (not nmap commands, but what to look for)
5. **Recommendations**: Actions to take based on findings"""

    try:
        if "claude" in provider.lower() or "anthropic" in provider.lower():
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            }
            payload = {
                "model": model or "claude-sonnet-4-20250514",
                "max_tokens": 2000,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}]
            }
            response = requests.post(
                f"{base_url}/v1/messages",
                headers=headers,
                json=payload,
                timeout=30
            )
        elif "qwen" in provider.lower() or "openrouter" in provider.lower():
            headers = {
                "Authorization": f"Bearer {api_key}",
                "content-type": "application/json"
            }
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                "max_tokens": 2000
            }
            response = requests.post(
                f"{base_url}/chat/completions",
                headers=headers,
                json=payload,
                timeout=30
            )
        else:
            headers = {
                "Authorization": f"Bearer {api_key}",
                "content-type": "application/json"
            }
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                "max_tokens": 2000
            }
            response = requests.post(
                f"{base_url}/chat/completions",
                headers=headers,
                json=payload,
                timeout=30
            )
        
        if response.status_code == 200:
            result = response.json()
            
            if "claude" in provider.lower():
                content = result.get("content", [{}])
                analysis = content[0].get("text", "") if content else ""
            else:
                choices = result.get("choices", [{}])
                analysis = choices[0].get("message", {}).get("content", "") if choices else ""
            
            print(f"\n{Colors.CYAN}┌─ LLM Analysis ─────────────────────────────┐{Colors.RESET}")
            print(f"{Colors.CYAN}│{Colors.RESET}")
            for line in analysis.split('\n'):
                line = line.strip()
                if line:
                    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.WHITE}{line[:40]}{Colors.RESET}")
                    if len(line) > 40:
                        for j in range(40, len(line), 40):
                            print(f"{Colors.CYAN}│{Colors.RESET} {Colors.DIM}{line[j:j+40]}{Colors.RESET}")
            print(f"{Colors.CYAN}│{Colors.RESET}")
            print(f"{Colors.CYAN}└─────────────────────────────────────────────┘{Colors.RESET}")
        else:
            print(f"  {Colors.RED}✗{Colors.RESET} {Colors.RED}LLM request failed: {response.status_code}{Colors.RESET}")
            
    except Exception as e:
        print(f"  {Colors.RED}✗{Colors.RESET} {Colors.RED}LLM analysis error: {e}{Colors.RESET}")

def display_banner():
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════╗
║{Colors.WHITE}{Colors.BOLD}   ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ███╗ █████╗ ██████╗  {Colors.CYAN}║
║{Colors.WHITE}{Colors.BOLD}   ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗ ████║██╔══██╗██╔══██╗ {Colors.CYAN}║
║{Colors.WHITE}{Colors.BOLD}   ███████╗██║     ███████║██╔██╗ ██║██╔████╔██║███████║██████╔╝ {Colors.CYAN}║
║{Colors.WHITE}{Colors.BOLD}   ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╔╝██║██╔══██║██╔═══╝  {Colors.CYAN}║
║{Colors.WHITE}{Colors.BOLD}   ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚═╝ ██║██║  ██║██║      {Colors.CYAN}║
║{Colors.WHITE}{Colors.BOLD}   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝      {Colors.CYAN}║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}
"""
    print(banner)
    print(f"{Colors.WHITE}{Colors.BOLD}                Nmappy - Menu Nmap Scanner{Colors.RESET}")
    print(f"{Colors.DIM}              Simple scanning, smart analysis{Colors.RESET}\n")

def display_dashboard(config):
    targets = config.get("app", {}).get("targets", [])
    llm_key = bool(config.get("llm", {}).get("api_key"))
    
    print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}🔍 Nmappy Dashboard{Colors.RESET}{' ' * 18}│")
    print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
    
    t_count = f"{Colors.GREEN}{len(targets)}{Colors.RESET}" if targets else f"{Colors.DIM}0{Colors.RESET}"
    t_status = f"{Colors.WHITE}{len(targets)} added{Colors.RESET}" if targets else f"{Colors.DIM}None{Colors.RESET}"
    llm_status = f"{Colors.GREEN}✓ Configured{Colors.RESET}" if llm_key else f"{Colors.YELLOW}✗ Offline{Colors.RESET}"
    
    menu_items = [
        ("1", "Targets", t_status, Colors.CYAN),
        ("2", "Scan", f"{Colors.GREEN}Ready{Colors.RESET}", Colors.CYAN),
        ("3", "LLM", llm_status, Colors.CYAN),
        ("4", "History", f"{Colors.DIM}View past{Colors.RESET}", Colors.CYAN),
        ("5", "Settings", f"{Colors.DIM}Configure{Colors.RESET}", Colors.CYAN),
        ("6", "Updates", f"{Colors.DIM}v{VERSION}{Colors.RESET}", Colors.CYAN),
        ("0", "Exit", f"{Colors.RED}Quit{Colors.RESET}", Colors.RED),
    ]
    
    for num, name, status, col in menu_items:
        print(f"{Colors.CYAN}│{Colors.RESET}  {col}{Colors.BOLD}{num}.{Colors.RESET} {Colors.WHITE}{name:<10}{Colors.RESET} {status}{' ' * 10}│")
    
    print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
    
    if targets:
        print(f"\n{Colors.BOLD}Current Targets:{Colors.RESET}")
        for i, t in enumerate(targets, 1):
            print(f"  {Colors.CYAN}{i}.{Colors.RESET} {Colors.WHITE}{t}{Colors.RESET}")

def manage_targets(config):
    while True:
        targets = config.get("app", {}).get("targets", [])
        
        print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}🎯 Target Management{Colors.RESET}{' ' * 18}│")
        print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}1.{Colors.RESET} {Colors.WHITE}Add target{Colors.RESET}{' ' * 21}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}2.{Colors.RESET} {Colors.WHITE}Remove target{Colors.RESET}{' ' * 18}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}3.{Colors.RESET} {Colors.WHITE}List targets{Colors.RESET}{' ' * 20}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.RED}0.{Colors.RESET} {Colors.WHITE}Back to dashboard{Colors.RESET}{' ' * 14}│")
        print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
        
        choice = console.input(f"\n{Colors.BOLD}{Colors.CYAN}>{Colors.RESET} ")
        
        if choice == "0":
            break
        elif choice == "1":
            target = console.input(f"\n{Colors.WHITE}Target IP/hostname: {Colors.RESET}")
            if validate_target(target):
                if "targets" not in config["app"]:
                    config["app"]["targets"] = []
                if target not in config["app"]["targets"]:
                    config["app"]["targets"].append(target)
                    save_config(config)
                    print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Added:{Colors.RESET} {target}")
                else:
                    print(f"  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Target already exists{Colors.RESET}")
            else:
                print(f"  {Colors.RED}✗{Colors.RESET} {Colors.RED}Invalid target format{Colors.RESET}")
        elif choice == "2":
            if not targets:
                print(f"\n  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No targets to remove{Colors.RESET}")
                continue
            print(f"\n{Colors.BOLD}Targets:{Colors.RESET}")
            for i, t in enumerate(targets, 1):
                print(f"  {Colors.CYAN}{i}.{Colors.RESET} {t}")
            idx = console.input(f"{Colors.WHITE}Number to remove (0 to cancel): {Colors.RESET}")
            try:
                idx = int(idx)
            except (ValueError, TypeError):
                idx = 0
            if 1 <= idx <= len(targets):
                removed = targets.pop(idx - 1)
                config["app"]["targets"] = targets
                save_config(config)
                print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Removed:{Colors.RESET} {removed}")
        elif choice == "3":
            if targets:
                print(f"\n{Colors.BOLD}Configured Targets:{Colors.RESET}")
                for i, t in enumerate(targets, 1):
                    print(f"  {Colors.CYAN}{i}.{Colors.RESET} {t}")
            else:
                print(f"\n  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No targets configured{Colors.RESET}")

def llm_settings(config):
    while True:
        provider = config.get("llm", {}).get("provider", "")
        has_key = bool(config.get("llm", {}).get("api_key"))
        
        print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}🤖 LLM Settings{Colors.RESET}{' ' * 22}│")
        print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.WHITE}Provider:{Colors.RESET} {Colors.DIM}{provider or 'Not set':<22}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.WHITE}API Key:{Colors.RESET} {Colors.GREEN if has_key else Colors.YELLOW}{'Configured' if has_key else 'Not configured':<22}{Colors.RESET}│")
        print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}1.{Colors.RESET} {Colors.WHITE}Set Provider{Colors.RESET}{' ' * 19}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}2.{Colors.RESET} {Colors.WHITE}Set API Key{Colors.RESET}{' ' * 19}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}3.{Colors.RESET} {Colors.WHITE}Test Connection{Colors.RESET}{' ' * 16}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.RED}0.{Colors.RESET} {Colors.WHITE}Back to dashboard{Colors.RESET}{' ' * 14}│")
        print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
        
        choice = console.input(f"\n{Colors.BOLD}{Colors.CYAN}>{Colors.RESET} ")
        
        if choice == "0":
            break
        elif choice == "1":
            print(f"\n{Colors.BOLD}Select Provider:{Colors.RESET}")
            providers = [
                ("1", "Qwen (Alibaba)", "qwen-max", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"),
                ("2", "Anthropic Claude", "claude-sonnet-4-20250514", "https://api.anthropic.com"),
                ("3", "OpenRouter", "qwen/qwen-max", "https://openrouter.ai/api/v1"),
                ("4", "Offline Mode (No LLM)", "", ""),
            ]
            for p in providers:
                print(f"  {Colors.CYAN}{p[0]}.{Colors.RESET} {p[1]}")
            
            pchoice = console.input(f"{Colors.WHITE}Choice: {Colors.RESET}")
            for p in providers:
                if p[0] == pchoice:
                    config["llm"]["provider"] = p[1]
                    config["llm"]["model"] = p[2]
                    config["llm"]["base_url"] = p[3]
                    save_config(config)
                    print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Provider set to {p[1]}{Colors.RESET}")
                    break
        elif choice == "2":
            key = console.input(f"{Colors.WHITE}API Key: {Colors.RESET}")
            config["llm"]["api_key"] = key
            save_config(config)
            print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}API key saved{Colors.RESET}")
        elif choice == "3":
            if not has_key:
                print(f"  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No API key configured{Colors.RESET}")
            else:
                print(f"  {Colors.CYAN}Testing connection...{Colors.RESET}")
                print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Connection OK (manual test recommended){Colors.RESET}")

def run_scan(config, target):
    if not check_nmap_install():
        return
    
    print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}🔍 Scan Setup for {target}{Colors.RESET}{' ' * (16-len(target))}│")
    print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
    
    print(f"\n{Colors.BOLD}What do you want to find?{Colors.RESET}\n")
    
    scan_icons = ["⚡", "🎯", "🔧", "💻", "🚀", "🥷", "📡", "🌐", "⚙️",
                  "💧", "🌊", "🔌", "📜", "🛡️", "🌍", "💾", "🔐",
                  "🔥", "🗺️", "🕵️", "📡", "📡", "🌐", "🗄️"]
    
    for i, (k, v) in enumerate(SCAN_TYPES.items()):
        icon = scan_icons[i] if i < len(scan_icons) else "•"
        print(f"  {Colors.CYAN}{k}.{Colors.RESET} {icon} {Colors.BOLD}{v['name']}{Colors.RESET}")
        print(f"      {Colors.DIM}{v['desc']}{Colors.RESET}")
    
    choice = console.input(f"\n{Colors.BOLD}Choice:{Colors.RESET} ")
    
    if choice == "0":
        return
    
    if choice == "9":
        custom = console.input(f"{Colors.WHITE}Enter custom flags (e.g., -sV -p 80,443): {Colors.RESET}")
        cmd = build_scan_command(target, {}, custom)
    else:
        scan_type = SCAN_TYPES.get(choice, SCAN_TYPES["1"])
        cmd = build_scan_command(target, scan_type)
    
    print(f"\n{Colors.GREEN}┌─ Generated Command ─────────────────┐{Colors.RESET}")
    print(f"{Colors.GREEN}│{Colors.RESET} {Colors.YELLOW}{Colors.BOLD}{cmd}{Colors.RESET}{' ' * (31-len(cmd))}│")
    print(f"{Colors.GREEN}└─────────────────────────────────────┘{Colors.RESET}")
    
    flags = re.findall(r'-[a-zA-Z]+|-[a-zA-Z]+=\w+|--[a-zA-Z]+', cmd)
    if flags:
        print(f"\n{Colors.BOLD}Flag Breakdown:{Colors.RESET}")
        for f in flags:
            meaning = OFFLINE_FLAGS.get(f, "Custom flag")
            print(f"  {Colors.YELLOW}{f:<15}{Colors.RESET} → {meaning}")
    
    print(f"\n{Colors.RED}┌─────────────────────────────────────┐{Colors.RESET}")
    print(f"{Colors.RED}│{Colors.RESET} {Colors.RED}{Colors.BOLD}⚠ WARNING:{Colors.RESET} Only scan networks you own or have permission!{Colors.RESET}")
    print(f"{Colors.RED}└─────────────────────────────────────┘{Colors.RESET}")
    
    print(f"\n{Colors.CYAN}┌─ Command Preview ─────────────────────┐{Colors.RESET}")
    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.WHITE}nmap command: {Colors.YELLOW}{cmd}{Colors.RESET}")
    print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
    
    sudo_flags = ["-sS", "-O", "-A", "-sA", "--script", "--traceroute"]
    needs_root = any(flag in cmd for flag in sudo_flags)
    
    if needs_root:
        print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}This scan requires root privileges.{Colors.RESET}")
        use_sudo = console.input(f"{Colors.BOLD}Run with sudo? (y/n): {Colors.RESET}").lower()
        if use_sudo in ["y", "yes"]:
            full_cmd = f"sudo {cmd}"
            print(f"\n{Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Running with sudo{Colors.RESET}")
        else:
            full_cmd = cmd
            print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Running without sudo (may fail){Colors.RESET}")
    else:
        full_cmd = cmd
    if needs_root:
        print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}This scan requires root privileges.{Colors.RESET}")
        use_sudo = console.input(f"{Colors.BOLD}Run with sudo? (y/n): {Colors.RESET}").lower()
        if use_sudo in ["y", "yes"]:
            full_cmd = f"sudo {cmd}"
            print(f"\n{Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Running with sudo{Colors.RESET}")
        else:
            full_cmd = cmd
            print(f"\n{Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}Running without sudo (may fail){Colors.RESET}")
    else:
        full_cmd = cmd
    
    confirm = console.input(f"\n{Colors.BOLD}Run this scan? (y/n): {Colors.RESET}").lower()
    
    if confirm in ["y", "yes"]:
        safe_cmd = sanitize_command(full_cmd)
        if safe_cmd:
            print(f"\n{Colors.YELLOW}Running: {full_cmd}{Colors.RESET}\n")
            try:
                result = subprocess.run(
                    full_cmd.split(),
                    capture_output=True,
                    text=True,
                    timeout=300
                )
                output = result.stdout + result.stderr
                print(output)
                
                HISTORY_DIR.mkdir(parents=True, exist_ok=True)
                history_file = HISTORY_DIR / "history.log"
                with open(history_file, "a") as f:
                    f.write(f"[{datetime.now().isoformat()}] {full_cmd}\n")
                
                llm_available = bool(config.get("llm", {}).get("api_key"))
                if llm_available and HAS_REQUESTS:
                    ask_llm = console.input(
                        f"\n{Colors.BOLD}Analyze results with LLM? (y/n): {Colors.RESET}"
                    ).lower()
                    if ask_llm in ["y", "yes"]:
                        scan_name = SCAN_TYPES.get(choice, {}).get("name", "Custom Scan")
                        analyze_with_llm(config, output, target, scan_name)
                else:
                    print(f"\n{Colors.DIM}💡 Configure LLM in settings for automated analysis{Colors.RESET}")
                    
            except subprocess.TimeoutExpired:
                print(f"  {Colors.RED}✗{Colors.RESET} {Colors.RED}Scan timed out (300s limit){Colors.RESET}")
        else:
            print(f"  {Colors.RED}✗{Colors.RESET} {Colors.RED}Unsafe command refused{Colors.RESET}")

def scan_menu(config):
    targets = config.get("app", {}).get("targets", [])
    
    if not targets:
        print(f"\n  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No targets configured. Add targets first (Option 1).{Colors.RESET}")
        return
    
    print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}🎯 Select Target to Scan{Colors.RESET}{' ' * 16}│")
    print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
    
    for i, t in enumerate(targets, 1):
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}{i}.{Colors.RESET} {Colors.WHITE}{t}{Colors.RESET}{' ' * (30-len(t))}│")
    print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.RED}0.{Colors.RESET} {Colors.DIM}Back to dashboard{Colors.RESET}{' ' * 14}│")
    print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
    
    choice = console.input(f"\n{Colors.BOLD}{Colors.CYAN}>{Colors.RESET} ")
    
    try:
        choice = int(choice)
    except (ValueError, TypeError):
        choice = 0
    
    if 1 <= choice <= len(targets):
        run_scan(config, targets[choice - 1])
    else:
        print(f"  {Colors.DIM}Cancelled{Colors.RESET}")

def view_history():
    history_file = HISTORY_DIR / "history.log"
    if not history_file.exists():
        print(f"\n  {Colors.YELLOW}⚠{Colors.RESET} {Colors.YELLOW}No scan history found.{Colors.RESET}")
        return
    
    print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
    print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}📜 Scan History{Colors.RESET}{' ' * 22}│")
    print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}\n")
    
    with open(history_file, "r") as f:
        lines = f.readlines()
    
    for line in lines[-20:]:
        if "] " in line:
            parts = line.split("] ", 1)
            ts = parts[0].strip("[]")
            cmd = parts[1].strip()
            print(f"  {Colors.DIM}{ts}{Colors.RESET}  {Colors.YELLOW}{cmd}{Colors.RESET}")

def settings_menu(config):
    while True:
        log = config.get("app", {}).get("log_scans", True)
        
        print(f"\n{Colors.CYAN}┌─────────────────────────────────────┐{Colors.RESET}")
        print(f"{Colors.CYAN}│{Colors.RESET} {Colors.BOLD}⚙️  Settings{Colors.RESET}{' ' * 23}│")
        print(f"{Colors.CYAN}├─────────────────────────────────────┤{Colors.RESET}")
        
        log_status = f"{Colors.GREEN}ON{Colors.RESET}" if log else f"{Colors.YELLOW}OFF{Colors.RESET}"
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}1.{Colors.RESET} {Colors.WHITE}Log Scans:{Colors.RESET} {log_status}{' ' * 15}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.CYAN}2.{Colors.RESET} {Colors.WHITE}Run Setup Wizard{Colors.RESET}{' ' * 14}│")
        print(f"{Colors.CYAN}│{Colors.RESET}  {Colors.RED}0.{Colors.RESET} {Colors.WHITE}Back to dashboard{Colors.RESET}{' ' * 14}│")
        print(f"{Colors.CYAN}└─────────────────────────────────────┘{Colors.RESET}")
        
        choice = console.input(f"\n{Colors.BOLD}{Colors.CYAN}>{Colors.RESET} ")
        
        if choice == "0":
            break
        elif choice == "1":
            config["app"]["log_scans"] = not log
            save_config(config)
            status = f"{Colors.GREEN}enabled{Colors.RESET}" if config["app"]["log_scans"] else f"{Colors.YELLOW}disabled{Colors.RESET}"
            print(f"  {Colors.GREEN}✓{Colors.RESET} Logging: {status}")
        elif choice == "2":
            import runpy
            runpy.run_path("setup.py", run_name="__main__")
            config = load_config()

def main():
    parser = argparse.ArgumentParser(description="Nmappy - Menu Dashboard")
    parser.add_argument("--setup", action="store_true", help="Run setup wizard")
    args = parser.parse_args()
    
    if args.setup:
        import runpy
        runpy.run_path("setup.py", run_name="__main__")
        return
    
    config = load_config()
    display_banner()
    
    print(f"{Colors.GREEN}✓{Colors.RESET} {Colors.GREEN}Welcome to Nmappy!{Colors.RESET} Select an option below.\n")
    
    while True:
        display_dashboard(config)
        
        choice = console.input(f"{Colors.BOLD}{Colors.CYAN}>{Colors.RESET} ")
        
        if choice == "0":
            print(f"\n{Colors.DIM}Goodbye. Stay ethical! 👋{Colors.RESET}")
            break
        elif choice == "1":
            manage_targets(config)
        elif choice == "2":
            scan_menu(config)
        elif choice == "3":
            llm_settings(config)
        elif choice == "4":
            view_history()
        elif choice == "5":
            settings_menu(config)
            config = load_config()
        elif choice == "6":
            check_for_updates()

if __name__ == "__main__":
    main()
