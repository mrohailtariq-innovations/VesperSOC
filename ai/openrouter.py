"""Privacy-first, rate-limited OpenRouter analysis assistant.

The deterministic local pipeline does not depend on this module. Requests are
opt-in, secrets come from the environment, and only minimized structured
metadata is sent by default.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import date
from typing import Any, Mapping

SENSITIVE_KEY_PARTS = ("password", "passwd", "secret", "token", "api_key", "private_key", "credential", "authorization")


def sanitize_for_ai(value: Any, key: str = "") -> Any:
    lowered = key.lower()
    if any(part in lowered for part in SENSITIVE_KEY_PARTS):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {str(k): sanitize_for_ai(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_for_ai(item, key) for item in value[:100]]
    if isinstance(value, str):
        return value[:2000]
    return value


class RateLimitExceeded(RuntimeError):
    """Raised locally when an AI request would exceed configured limits."""


class RateLimiter:
    def __init__(self, per_minute: int, per_hour: int, daily_limit: int, cooldown_seconds: int = 0):
        self.per_minute = per_minute
        self.per_hour = per_hour
        self.daily_limit = daily_limit
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._minute: deque[float] = deque()
        self._hour: deque[float] = deque()
        self._day = date.today()
        self._daily_count = 0
        self._last_request = 0.0

    def _reset_day_if_needed(self) -> None:
        today = date.today()
        if today != self._day:
            self._day = today
            self._daily_count = 0

    def acquire(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._reset_day_if_needed()
            while self._minute and now - self._minute[0] >= 60:
                self._minute.popleft()
            while self._hour and now - self._hour[0] >= 3600:
                self._hour.popleft()
            if self._minute and now - self._last_request < self.cooldown_seconds:
                raise RateLimitExceeded(f"AI cooldown active for {self.cooldown_seconds} seconds")
            if len(self._minute) >= self.per_minute:
                raise RateLimitExceeded("AI requests-per-minute limit reached")
            if len(self._hour) >= self.per_hour:
                raise RateLimitExceeded("AI requests-per-hour limit reached")
            if self._daily_count >= self.daily_limit:
                raise RateLimitExceeded("AI daily request limit reached")
            self._minute.append(now)
            self._hour.append(now)
            self._daily_count += 1
            self._last_request = now


class OpenRouterClient:
    def __init__(self, config: Mapping[str, Any], api_key: str | None = None):
        self._config = config
        self._api_key = api_key or os.environ.get("OPENROUTER_API_KEY")
        ai = config.get("ai", {})
        self._model = ai.get("model") or "openai/gpt-4o-mini"
        self._max_tokens = int(ai.get("max_tokens_per_request", 1000))
        self._limiter = RateLimiter(
            int(ai.get("requests_per_minute", 5)), int(ai.get("requests_per_hour", 60)),
            int(ai.get("daily_limit", 100)), int(ai.get("cooldown_seconds", 0)),
        )

    @property
    def configured(self) -> bool:
        return bool(self._api_key and self._config.get("ai", {}).get("enabled", False))

    def analyze(self, prompt: str, metadata: Mapping[str, Any]) -> str:
        if not self.configured:
            raise RuntimeError("AI analysis is disabled or OPENROUTER_API_KEY is not configured")
        self._limiter.acquire()
        payload = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": "You are a defensive Windows SOC analysis assistant. Do not invent evidence. State uncertainty clearly and recommend safe, reversible investigation steps."},
                {"role": "user", "content": f"{prompt}\n\nStructured evidence:\n{json.dumps(sanitize_for_ai(metadata), ensure_ascii=False, default=str)}"},
            ],
            "max_tokens": self._max_tokens,
        }
        request = urllib.request.Request(
            "https://openrouter.ai/api/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/mrohailtariq-innovations/VesperSOC",
                "X-Title": "Whisper Swap",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 401, 403):
                raise RuntimeError(f"OpenRouter request rejected with HTTP {exc.code}; local monitoring continues") from exc
            raise RuntimeError(f"OpenRouter request failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"OpenRouter request failed: {exc}") from exc

        try:
            return str(body["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError("OpenRouter returned an unexpected response shape") from exc
