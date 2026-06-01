import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from loguru import logger
import database

REPORTS_DIR = "reports"
TEMPLATE_DIR = "reports"
TEMPLATE_FILE = "template.md.j2"

def generate_daily_report():
    """Extracts daily metrics and compiles a markdown threat report."""
    today = datetime.now().strftime("%Y-%m-%d")
    logger.info(f"[*] Generating SOC Threat Report for {today}...")

    # 1. Gather the data from our optimized database
    metrics = database.get_daily_metrics(today)
    
    if metrics is None or metrics["total_alerts"] == 0:
        logger.warning(f"[-] No alerts found for {today}. Report will be empty.")

    # 2. Load the Jinja2 template
    try:
        env = Environment(loader=FileSystemLoader(TEMPLATE_DIR))
        template = env.get_template(TEMPLATE_FILE)
    except Exception as e:
        logger.error(f"[!] Failed to load template {TEMPLATE_FILE}: {e}")
        return

    # 3. Render the data into the template
    markdown_content = template.render(metrics)

    # 4. Save the final report
    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_filename = f"{REPORTS_DIR}/{today}_SOC_Report.md"
    
    try:
        with open(report_filename, "w") as f:
            f.write(markdown_content)
        logger.success(f"[+] Successfully generated report: {report_filename}")
    except Exception as e:
        logger.error(f"[!] Failed to write report file: {e}")

if __name__ == "__main__":
    generate_daily_report()