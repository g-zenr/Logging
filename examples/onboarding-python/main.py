"""Sample App B (Python): full onboarding loop using the Logging Python SDK.

Env: LOGGING_BASE_URL, LOGGING_TOKEN, APP_ID, ORG_ID, ENV_NAME.
Requires: pip install httpx
"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "sdk", "python"))

from logging_client import LoggingClient  # noqa: E402

base = os.environ["LOGGING_BASE_URL"]
token = os.environ["LOGGING_TOKEN"]
app = os.environ["APP_ID"]
org = os.getenv("ORG_ID", "org001")
env = os.getenv("ENV_NAME", "production")

client = LoggingClient(base_url=base, token=lambda: token, org=org, app=app,
                       env=env, service="app-b")
now = datetime.now(timezone.utc).isoformat()
client.info("app-b started", attributes={"version": "1.0"})
client.activity("file.downloaded", message="file fetched",
                attributes={"actor": "bob", "occurred_at": now})
client.audit("record.updated", message="record updated",
             attributes={"actor": "bob", "changed_fields": ["status"]})
client.security("permission.denied", message="denied",
                attributes={"actor": "bob", "api_key": "should-be-redacted"})
client.business("invoice.issued", message="invoice issued",
                attributes={"invoice_id": "inv-b1"})
client.flush()
client.close()
print("APP-B OK", app, env)
