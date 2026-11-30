"""FastAPI integration example (placeholders only — no real secrets)."""
import os

from fastapi import Depends, FastAPI, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from sdk.python.logging_client import LoggingClient

app = FastAPI()
bearer = HTTPBearer(auto_error=False)

client = LoggingClient(
    base_url=os.getenv("LOGGING_BASE_URL", "http://localhost:8081"),
    token=lambda: os.getenv("LOGGING_TOKEN", ""),
    org="org001",
    app="example-app",
    env="development",
    service="api",
)


@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    response = await call_next(request)
    client.info(
        f"{request.method} {request.url.path} -> {response.status_code}",
        attributes={"route": request.url.path, "status": response.status_code},
    )
    return response


@app.post("/documents/{doc_id}/publish")
def publish(doc_id: str, creds: HTTPAuthorizationCredentials = Depends(bearer)):
    actor = "unknown"
    if creds:
        actor = "bearer-subject"  # decode via SSO in real app; never log the token
    client.audit("document.published", message="Document published",
                 attributes={"resource_type": "document", "resource_id": doc_id, "actor": actor})
    return {"status": "published", "id": doc_id}
