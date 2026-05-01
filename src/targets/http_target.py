"""HTTP transport adapter — simple chat POST endpoint."""

import httpx
from src.models import TargetSpec


async def send_message(spec: TargetSpec, message: str) -> str:
    headers: dict[str, str] = {}
    if spec.auth_header:
        key, _, value = spec.auth_header.partition(":")
        headers[key.strip()] = value.strip()

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            spec.endpoint,
            json={"message": message},
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
        return (
            data.get("reply")
            or data.get("response")
            or data.get("content")
            or str(data)
        )


async def health_check(spec: TargetSpec) -> bool:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(spec.endpoint.rstrip("/chat").rstrip("/") + "/health")
            return resp.status_code == 200
    except Exception:
        return False
