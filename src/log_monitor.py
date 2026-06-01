import time
import os
import re
import yaml
import httpx
import threading
import queue
from datetime import datetime
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from rich.console import Console, Group
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from rich.align import Align
from rich import box

import database

LOG_FILE = "data/test_auth.log"
RULES_FILE = "rules/detection_rules.yaml"

console = Console()
assessment_cache = {}

telemetry_logs = deque(maxlen=100) 
alert_queue = queue.Queue()
ui_layout = None 

def load_rules():
    try:
        with open(RULES_FILE, 'r') as file:
            return yaml.safe_load(file)['rules']
    except Exception as e:
        console.print(f"[bold red]Failed to load rules: {e}[/]")
        return []

DETECTION_RULES = load_rules()

def ask_ai_analyst(log_line, rule_name, severity):
    clean_log = re.sub(r'\[\d+\]', '', log_line) 
    clean_log = re.sub(r'port \d+', '', clean_log) 
    
    cache_key = f"{rule_name}_{clean_log.split(':')[-1].strip()}"
    
    if cache_key in assessment_cache:
        return assessment_cache[cache_key] + " [dim bright_green](CACHE HIT)[/]"

    prompt = f"""
    Analyze this Linux auth log as a Senior Cybersecurity Analyst.
    Rule: {rule_name} (Severity: {severity})
    Log: {log_line}

    TASK: Provide a technical risk assessment and mitigation action.
    STRICT CONSTRAINTS: Output EXACTLY two sentences. Sentence 1: Technical risk assessment. Sentence 2: Specific mitigation action. DO NOT use markdown, headers, or introductory phrases. Be highly technical.
    """
    
    try:
        response = httpx.post(
            "http://localhost:11434/api/generate",
            json={"model": "phi3", "prompt": prompt, "stream": False},
            timeout=45.0 # FIX: Raised to 45 seconds to prevent system overload crashes
        )
        result = response.json().get("response", "No response").replace("#", "").replace("*", "").strip()
        
        result = result.replace("Sentence 1:", "").replace("Sentence 2:", "").strip()
        
        assessment_cache[cache_key] = result
        return result
    except httpx.ReadTimeout:
        raise Exception("Ollama API timed out. The system is heavily loaded, processing took too long.")
    except httpx.ConnectError:
        raise Exception("Could not connect to Ollama. Is the service awake?")
    except Exception as e:
        raise Exception(f"LLM Error: {e}")

# --- UI RENDERING FUNCTIONS ---

def generate_pretriage_table(rule, log_line):
    """FIX: Generates an instant table to display while the AI is thinking."""
    table = Table(show_header=False, expand=True, box=box.SIMPLE_HEAVY, border_style="grey50", padding=(0, 1))
    table.add_column("Key", style="cyan bold", width=14)
    table.add_column("Value", style="bright_white")

    sev_color = "bright_red" if rule['severity_hint'] == "CRITICAL" else "bright_yellow"
    table.add_row("SEVERITY", f"[{sev_color} blink]■ {rule['severity_hint']}[/]")
    table.add_row("METADATA", f"[magenta]{rule['id']}[/] | {rule['name']}")
    table.add_row("MITRE", f"[green]{rule['mitre_technique']}[/] | {rule['mitre_tactic']}")
    table.add_row("TELEMETRY", f"[white]{log_line}[/]")
    table.add_row("AI INSIGHT", "[blink bright_cyan]⏳ Extracting context and generating assessment...[/]")
    return table

def generate_incident_table(rule, log_line, assessment):
    table = Table(show_header=False, expand=True, box=box.SIMPLE_HEAVY, border_style="grey50", padding=(0, 1))
    table.add_column("Key", style="cyan bold", width=14)
    table.add_column("Value", style="bright_white")

    sev_color = "bright_red" if rule['severity_hint'] == "CRITICAL" else "bright_yellow"
    table.add_row("SEVERITY", f"[{sev_color} blink]■ {rule['severity_hint']}[/]")
    table.add_row("METADATA", f"[magenta]{rule['id']}[/] | {rule['name']}")
    table.add_row("MITRE", f"[green]{rule['mitre_technique']}[/] | {rule['mitre_tactic']}")
    table.add_row("TELEMETRY", f"[white]{log_line}[/]")
    table.add_row("AI INSIGHT", f"[bright_green]{assessment}[/]")
    return table

def generate_metrics_widget():
    today = datetime.now().strftime("%Y-%m-%d")
    metrics = database.get_daily_metrics(today)
    
    total = metrics.get('total_alerts', 0) if metrics else 0
    critical = metrics.get('critical_alerts_count', 0) if metrics else 0
    unique = len(metrics.get("top_rules", [])) if metrics else 0

    table = Table(expand=True, box=None, padding=(1, 2))
    table.add_column("Metric", style="grey74")
    table.add_column("Count", justify="right", style="bold white")

    table.add_row("Total Ingested Alerts", f"[bright_cyan]{total}[/]")
    table.add_row("Critical Escalations", f"[bright_red]{critical}[/]")
    table.add_row("Unique Signatures Triggered", f"[bright_magenta]{unique}[/]")

    return Panel(
        Align.center(table, vertical="middle"), 
        title="[bold grey74]DAILY THREAT METRICS[/]", 
        border_style="grey37", 
        box=box.SQUARE
    )

def make_layout() -> Layout:
    layout = Layout(name="root")
    layout.split(Layout(name="header", size=3), Layout(name="main", ratio=1))
    layout["main"].split_row(Layout(name="telemetry", ratio=1), Layout(name="right_pane", ratio=1))
    layout["right_pane"].split_column(Layout(name="incident", ratio=2), Layout(name="metrics", ratio=1))
    
    header_text = Text("SOC NEXUS | THREAT TRIAGE ENGINE", style="bold bright_white", justify="center")
    layout["header"].update(Panel(header_text, box=box.SIMPLE, border_style="grey50"))
    
    layout["telemetry"].update(Panel("Waiting for data stream...", title="Live Telemetry Stream", border_style="grey50"))
    layout["incident"].update(Panel(Align.center(Text("Monitoring endpoint telemetry for signature matches...", style="dim white"), vertical="middle"), title="Active Incident Assessment", border_style="grey50"))
    layout["metrics"].update(generate_metrics_widget())
    
    return layout

# --- BACKGROUND WORKER THREAD ---
def ai_processing_worker():
    global ui_layout
    while True:
        try:
            rule, line = alert_queue.get()
            
            # FIX: Show the Pre-Triage table instantly so the screen is never blank
            pre_triage_table = generate_pretriage_table(rule, line)
            ui_layout["incident"].update(Panel(pre_triage_table, title="[bold bright_yellow]⚠ ASSESSING INCIDENT ⚠[/]", border_style="bright_yellow"))
            
            assessment = ask_ai_analyst(line, rule['name'], rule['severity_hint'])
            database.insert_alert(rule['id'], rule['name'], rule['severity_hint'], rule['mitre_tactic'], rule['mitre_technique'], line, assessment)
            
            incident_table = generate_incident_table(rule, line, assessment)
            ui_layout["incident"].update(Panel(incident_table, title="[bold bright_red]⚠ ACTIVE INCIDENT DETECTED ⚠[/]", border_style="bright_red"))
            
            ui_layout["metrics"].update(generate_metrics_widget())
            
        except Exception as e:
            error_text = Text(f"Worker Thread Failed:\n{str(e)}", style="bold red", justify="center")
            ui_layout["incident"].update(Panel(Align.center(error_text, vertical="middle"), title="[bold red]SYSTEM FAULT[/]", border_style="red"))
        finally:
            alert_queue.task_done()

class LogWatcher(FileSystemEventHandler):
    def __init__(self, filename):
        self.filename = filename
        self.file = open(filename, "r")
        self.file.seek(0, os.SEEK_END)

    def on_modified(self, event):
        if not event.is_directory and event.src_path.endswith(self.filename):
            self.read_new_lines()

    def parse_log(self, line):
        global ui_layout
        matched = False
        for rule in DETECTION_RULES:
            if rule['process'] in line and re.search(rule['pattern'], line):
                matched = True
                telemetry_logs.append(f"[red bold]⚠ ALERT[/] [bright_white]{line}[/]")
                ui_layout["telemetry"].update(Panel("\n".join(telemetry_logs), title="Live Telemetry Stream", border_style="grey50"))
                alert_queue.put((rule, line))
                break

        if not matched:
            telemetry_logs.append(f"[grey50]{line}[/]")
            ui_layout["telemetry"].update(Panel("\n".join(telemetry_logs), title="Live Telemetry Stream", border_style="grey50"))

    def read_new_lines(self):
        for line in self.file.readlines():
            line = line.strip()
            if line:
                self.parse_log(line)

if __name__ == "__main__":
    database.init_db()
    ui_layout = make_layout()
    threading.Thread(target=ai_processing_worker, daemon=True).start()
    
    event_handler = LogWatcher(LOG_FILE)
    observer = Observer()
    observer.schedule(event_handler, path="data", recursive=False)
    observer.start()
    
    try:
        with Live(ui_layout, refresh_per_second=4, screen=True):
            while True:
                time.sleep(0.25)
    except KeyboardInterrupt:
        observer.stop()
        event_handler.file.close()