import time
import traceback
from datetime import datetime
from browser_ai_engine import analyse_browser_activity

INTERVAL = 60

print("SSHCPS Browser AI Scheduler Started.", flush=True)
print("Analysis interval: 60 seconds.", flush=True)

while True:
    try:
        print(
            "\nAnalysis started:",
            datetime.now().isoformat(),
            flush=True
        )

        analyse_browser_activity()

    except Exception:
        traceback.print_exc()

    time.sleep(INTERVAL)
