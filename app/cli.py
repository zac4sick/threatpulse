"""Run one refresh from the command line: python -m app.cli

Writes to DATA_BUCKET (Cloud Storage) or DATA_PATH (local file). Used by the GitHub Actions workflow.
"""
import json
import logging
import os
from pathlib import Path

from . import pipeline, uptime
from .storage import Store

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
store = Store()
prev = store.load() or {}
ioc_path = Path(os.environ.get("IOC_PATH", store.local.parent / "iocs.json"))
try:
    prev_iocs = json.loads(ioc_path.read_text()).get("iocs", []) if ioc_path.exists() else []
except (ValueError, AttributeError):
    prev_iocs = []
data = pipeline.build(prev, prev_iocs=prev_iocs)
all_iocs = data.pop("_iocs")
store.save(data)
ioc_path.parent.mkdir(parents=True, exist_ok=True)
ioc_path.write_text(json.dumps({"generated": data["generated"], "days": int(os.environ.get("IOC_DAYS", 7)),
                                "count": len(all_iocs), "iocs": all_iocs}, ensure_ascii=False, separators=(",", ":")))

alerts = pipeline.new_p1(prev, data)
token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
if token and chat:
    if alerts:
        pipeline.telegram_alert(alerts, token, chat)
    pipeline.telegram_text(uptime.changes(prev.get("outages"), data["outages"]), token, chat)

print("sources:", {k: v["ok"] for k, v in data["source_status"].items()})
print("stats:", data["stats"], "| new P1:", len(alerts), "| IOCs stored:", len(all_iocs))
