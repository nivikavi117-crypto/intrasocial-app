"""Asynchronous I/O client using httpx and asyncio.gather for concurrent API fetching."""

from __future__ import annotations

import asyncio
from typing import Any, Coroutine, TypeVar
import httpx


T = TypeVar("T")


def run_async(coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely from synchronous UI or script code."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    # Fallback when called inside an environment with an active event loop.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class IntraSocialAsyncClient:
    """Async REST client demonstrating concurrent data fetching via asyncio.gather."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _headers(self, token: str | None = None) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def request(
        self,
        method: str,
        path: str,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Perform a single async HTTP request and return parsed JSON or raise ValueError."""
        headers = self._headers(token)
        if extra_headers:
            headers.update(extra_headers)
        async with httpx.AsyncClient(
            base_url=self.base_url, timeout=self.timeout
        ) as client:
            resp = await client.request(
                method=method.upper(),
                url=path,
                headers=headers,
                json=json_body,
                params=params,
            )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text or f"HTTP {resp.status_code}"
            raise ValueError(str(detail))
        if not resp.content:
            return {}
        return resp.json()

    async def bootstrap_workspace(
        self,
        token: str,
        category: str = "All",
        limit: int = 10,
        search: str = "",
    ) -> dict[str, Any]:
        """Concurrently fetch feed, directory, conversations, and integrations."""
        headers = self._headers(token)
        feed_params: dict[str, Any] = {"limit": limit}
        if category and category != "All":
            feed_params["category"] = category
        if search.strip():
            feed_params["search"] = search.strip()

        async with httpx.AsyncClient(
            base_url=self.base_url, timeout=self.timeout
        ) as client:
            me_task = client.get("/api/v1/auth/me", headers=headers)
            feed_task = client.get("/api/v1/posts", headers=headers, params=feed_params)
            users_task = client.get("/api/v1/users", headers=headers)
            convos_task = client.get("/api/v1/messages/conversations", headers=headers)
            integ_task = client.get("/api/v1/integrations/feed", headers=headers)

            me_r, feed_r, users_r, convos_r, integ_r = await asyncio.gather(
                me_task, feed_task, users_task, convos_task, integ_task
            )

        for resp in (me_r, feed_r, users_r, convos_r, integ_r):
            if resp.status_code >= 400:
                try:
                    detail = resp.json().get("detail", resp.text)
                except Exception:
                    detail = resp.text
                raise ValueError(str(detail))

        return {
            "me": me_r.json(),
            "feed": feed_r.json(),
            "users": users_r.json(),
            "conversations": convos_r.json(),
            "integrations": integ_r.json(),
        }

    async def probe_lan_services(self, urls: list[str]) -> list[dict[str, Any]]:
        """Concurrently check external/LAN HTTP health endpoints with strict timeouts."""
        async def _probe_one(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
            try:
                resp = await client.get(url)
                return {
                    "url": url,
                    "reachable": resp.status_code < 500,
                    "status_code": resp.status_code,
                }
            except Exception as exc:
                return {
                    "url": url,
                    "reachable": False,
                    "status_code": None,
                    "error": str(exc),
                }

        if not urls:
            return []
        async with httpx.AsyncClient(timeout=2.5) as client:
            return await asyncio.gather(*[_probe_one(client, u) for u in urls])
