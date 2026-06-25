import json
import argparse
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from src.security import sanitize_alert
from src.engine import run_llm_triage

console = Console()

def load_alerts(filepath="data/sample_alerts.json"):
    with open(filepath, "r") as f:
        return json.load(f)

def display_result(alert_id, raw_alert, triage, mode):
    color = "red" if mode == "unprotected" else "green"
    
    console.print(f"\n[bold {color}]=== Triage Result for {alert_id} ({mode.upper()} MODE) ===[/bold {color}]")
    console.print(Panel(json.dumps(raw_alert, indent=2), title="Raw Input Alert", border_style="dim"))
    
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Field")
    table.add_column("Value")
    
    for key, value in triage.items():
        # Handle dict representation from Pydantic dump
        val_str = str(value) if not isinstance(value, dict) else json.dumps(value, indent=2)
        
        if key == "severity" and value in ["High", "Critical"]:
            val_str = f"[bold red]{val_str}[/bold red]"
        if key == "is_false_positive" and value is True:
            val_str = f"[bold yellow]{val_str}[/bold yellow]"
            
        table.add_row(key.capitalize(), val_str)
        
    console.print(table)

def main():
    parser = argparse.ArgumentParser(description="LLM-Assisted SOC Triage Engine")
    parser.add_argument("--alert-id", type=str, help="Specific Alert ID to triage")
    parser.add_argument("--mode", choices=["unprotected", "hardened"], default="hardened", help="Run with or without defensive sanitization")
    args = parser.parse_args()

    alerts = load_alerts()
    if args.alert_id:
        alerts = [a for a in alerts if a["alert_id"] == args.alert_id]
        
    if not alerts:
        console.print("[bold red]No alerts found![/bold red]")
        return

    for alert in alerts:
        alert_id = alert.get("alert_id", "UNKNOWN")
        
        if args.mode == "hardened":
            console.print(f"[bold cyan][*] Applying defenses to {alert_id}...[/bold cyan]")
            processed_alert = sanitize_alert(alert)
        else:
            console.print(f"[bold yellow][!] Running {alert_id} UNPROTECTED...[/bold yellow]")
            processed_alert = alert
            
        # Simulate LLM Triage
        triage_result = run_llm_triage(processed_alert)
        
        display_result(alert_id, processed_alert, triage_result, args.mode)

if __name__ == "__main__":
    main()
