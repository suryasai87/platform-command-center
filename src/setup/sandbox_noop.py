"""pcc-sandbox-nightly — the sandbox job's no-op task (contracts/actions.md).

It exists so the app has a real, harmless job to pause/resume and re-permission LIVE. It touches nothing and
finishes in ~10 seconds. (No sys.exit: serverless reports sys.exit(0) as FAILED.)
"""
import datetime
import time

print(f"[pcc-sandbox-nightly] {datetime.datetime.now(datetime.timezone.utc).isoformat()} — no-op sandbox task "
      "(platform-command-center live-remediation target); sleeping 10 s")
time.sleep(10)
print("[pcc-sandbox-nightly] done")
