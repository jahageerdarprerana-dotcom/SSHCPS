import time
from ai_dashboard_updater import update_ai_analysis

print("SSHCPS AI Scheduler Started...")

while True:
    try:
        update_ai_analysis()
    except Exception as e:
        print("AI Analysis Error:", e)

    time.sleep(60)
