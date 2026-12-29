"""Real HTTP model providers for the optional AEGIS model gateway.

Standard library only (``urllib.request``).  Providers never log, store or return
credentials.  Errors carry a stable code and a message that contains no secret or
response body.  Tests use loopback HTTP servers and fake openers only.
"""
from __future__ import annotations

import json
import os
import socket
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

MAX_RESPONSE_BYTES = 4_000_000

# Injectable opener: callable(request, timeout=...) -> response-like object with
# read() and status/getcode().
Opener = Callable[..., Any]


class ProviderError(Exception):
    """Provider failure with a stable code and a secret-free message."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.code}: {self.message}"


def _validate_base_url(base_url: str, *, label: str = "base_url") -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise ProviderError("INVALID_BASE_URL", f"{label} must be a non-empty URL")
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ProviderError("INVALID_BASE_URL", f"{label} must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ProviderError("INVALID_BASE_URL", f"{label} must not contain credentials")
    return base_url.strip().rstrip("/")


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ProviderError("INVALID_TIMEOUT", "timeout must be a positive number")
    return float(timeout)


def _response_status(response: Any) -> int:
    status = getattr(response, "status", None)
    if status is None:
        getcode = getattr(response, "getcode", None)
        status = getcode() if callable(getcode) else 200
    try:
        return int(status)
    except Exception:
        return 0


def _close_response(response: Any) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _post_json(
    url: str,
    payload: dict,
    headers: dict[str, str],
    *,
    timeout: float,
    opener: Opener | None,
    provider_name: str,
) -> dict:
    """POST JSON and parse a JSON object response.  Errors never include keys."""
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProviderError("PROVIDER_REQUEST_INVALID", "messages could not be serialized") from exc
    request = Request(url, data=data, method="POST")
    for key, value in headers.items():
        request.add_header(key, value)
    call = opener if opener is not None else urlopen
    try:
        response = call(request, timeout=timeout)
    except HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        raise ProviderError("HTTP_ERROR", f"provider {provider_name} returned HTTP {exc.code}") from None
    except (socket.timeout, TimeoutError):
        raise ProviderError("PROVIDER_TIMEOUT", f"provider {provider_name} timed out") from None
    except URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise ProviderError("PROVIDER_TIMEOUT", f"provider {provider_name} timed out") from None
        raise ProviderError("PROVIDER_UNREACHABLE", f"provider {provider_name} is unreachable") from None
    except ProviderError:
        raise
    except Exception:
        raise ProviderError("PROVIDER_ERROR", f"provider {provider_name} request failed") from None
    try:
        status = _response_status(response)
        if status and not (200 <= status < 300):
            raise ProviderError("HTTP_ERROR", f"provider {provider_name} returned HTTP {status}")
        try:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        except (socket.timeout, TimeoutError):
            raise ProviderError("PROVIDER_TIMEOUT", f"provider {provider_name} timed out") from None
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProviderError("PROVIDER_RESPONSE_TOO_LARGE", f"provider {provider_name} response too large")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {provider_name} returned invalid JSON") from None
        if not isinstance(parsed, dict):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {provider_name} returned a non-object")
        return parsed
    finally:
        _close_response(response)


def _normalize_messages(messages: list[dict]) -> list[dict]:
    if not isinstance(messages, list) or not messages:
        raise ProviderError("INVALID_MESSAGES", "messages must be a non-empty list")
    out: list[dict] = []
    for item in messages:
        if not isinstance(item, dict):
            raise ProviderError("INVALID_MESSAGES", "each message must be an object")
        role = item.get("role")
        content = item.get("content")
        if not isinstance(role, str) or not role:
            raise ProviderError("INVALID_MESSAGES", "message role must be a non-empty string")
        if not isinstance(content, str):
            raise ProviderError("INVALID_MESSAGES", "message content must be a string")
        out.append({"role": role, "content": content})
    return out


class OpenAICompatibleProvider:
    """OpenAI-style ``/chat/completions`` provider (OpenAI, gateways, local servers).

    Classified as an external provider for the RoE ``external_model_content``
    policy.  Local deployments that need local-only classification should use
    ``OllamaProvider`` or pass an explicitly local provider object.
    """

    external: bool = True

    def __init__(
        self,
        name: str = "openai",
        *,
        model: str,
        api_key: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        base_url: str = "https://api.openai.com/v1",
        timeout: float = 30.0,
        opener: Opener | None = None,
    ) -> None:
        self.name = str(name)
        if not isinstance(model, str) or not model.strip():
            raise ProviderError("MODEL_REQUIRED", "model must be a non-empty string")
        self.model = model.strip()
        self._api_key = api_key
        self._api_key_env = api_key_env
        self.base_url = _validate_base_url(base_url)
        self.timeout = _validate_timeout(timeout)
        self._opener = opener

    def __repr__(self) -> str:
        return f"OpenAICompatibleProvider(name={self.name!r}, model={self.model!r}, base_url={self.base_url!r})"

    def _key(self) -> str | None:
        key = self._api_key
        if key is None:
            key = os.environ.get(self._api_key_env) or None
        return key

    def complete(self, messages: list[dict], *, max_tokens: int, model: str | None = None) -> str:
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise ProviderError("INVALID_MAX_TOKENS", "max_tokens must be a positive integer")
        key = self._key()
        if not key:
            raise ProviderError("API_KEY_MISSING", f"no API key configured for provider {self.name}")
        norm = _normalize_messages(messages)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {key}",
        }
        payload = {"model": model or self.model, "messages": norm, "max_tokens": max_tokens}
        body = _post_json(
            f"{self.base_url}/chat/completions",
            payload,
            headers,
            timeout=self.timeout,
            opener=self._opener,
            provider_name=self.name,
        )
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {self.name} response missing content") from None
        if not isinstance(content, str):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {self.name} returned non-text content")
        return content


class AnthropicProvider:
    """Anthropic ``/v1/messages`` provider (classified as external)."""

    external: bool = True

    def __init__(
        self,
        name: str = "anthropic",
        *,
        model: str,
        api_key: str | None = None,
        api_key_env: str = "ANTHROPIC_API_KEY",
        base_url: str = "https://api.anthropic.com",
        timeout: float = 30.0,
        opener: Opener | None = None,
    ) -> None:
        self.name = str(name)
        if not isinstance(model, str) or not model.strip():
            raise ProviderError("MODEL_REQUIRED", "model must be a non-empty string")
        self.model = model.strip()
        self._api_key = api_key
        self._api_key_env = api_key_env
        self.base_url = _validate_base_url(base_url)
        self.timeout = _validate_timeout(timeout)
        self._opener = opener

    def __repr__(self) -> str:
        return f"AnthropicProvider(name={self.name!r}, model={self.model!r}, base_url={self.base_url!r})"

    def _key(self) -> str | None:
        key = self._api_key
        if key is None:
            key = os.environ.get(self._api_key_env) or None
        return key

    def complete(self, messages: list[dict], *, max_tokens: int, model: str | None = None) -> str:
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise ProviderError("INVALID_MAX_TOKENS", "max_tokens must be a positive integer")
        key = self._key()
        if not key:
            raise ProviderError("API_KEY_MISSING", f"no API key configured for provider {self.name}")
        norm = _normalize_messages(messages)
        system_parts = [m["content"] for m in norm if m["role"] == "system"]
        chat = [m for m in norm if m["role"] != "system"]
        if not chat:
            raise ProviderError("INVALID_MESSAGES", "at least one non-system message is required")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
        }
        payload: dict[str, Any] = {
            "model": model or self.model,
            "max_tokens": max_tokens,
            "messages": chat,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        body = _post_json(
            f"{self.base_url}/v1/messages",
            payload,
            headers,
            timeout=self.timeout,
            opener=self._opener,
            provider_name=self.name,
        )
        blocks = body.get("content")
        if not isinstance(blocks, list):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {self.name} response missing content")
        texts: list[str] = []
        for block in blocks:
            if not isinstance(block, dict) or block.get("type") != "text":
                continue
            text = block.get("text")
            if isinstance(text, str):
                texts.append(text)
        if not texts:
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {self.name} returned no text blocks")
        return "".join(texts)


class OllamaProvider:
    """Local Ollama ``/api/chat`` provider (classified as local, not external)."""

    external: bool = False

    def __init__(
        self,
        name: str = "ollama",
        *,
        model: str,
        base_url: str | None = None,
        timeout: float = 30.0,
        opener: Opener | None = None,
    ) -> None:
        self.name = str(name)
        if not isinstance(model, str) or not model.strip():
            raise ProviderError("MODEL_REQUIRED", "model must be a non-empty string")
        self.model = model.strip()
        raw_base = base_url if base_url is not None else (os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434")
        if "://" not in raw_base:
            raw_base = "http://" + raw_base
        self.base_url = _validate_base_url(raw_base)
        self.timeout = _validate_timeout(timeout)
        self._opener = opener

    def __repr__(self) -> str:
        return f"OllamaProvider(name={self.name!r}, model={self.model!r}, base_url={self.base_url!r})"

    def complete(self, messages: list[dict], *, max_tokens: int, model: str | None = None) -> str:
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise ProviderError("INVALID_MAX_TOKENS", "max_tokens must be a positive integer")
        norm = _normalize_messages(messages)
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        payload = {"model": model or self.model, "messages": norm, "stream": False}
        body = _post_json(
            f"{self.base_url}/api/chat",
            payload,
            headers,
            timeout=self.timeout,
            opener=self._opener,
            provider_name=self.name,
        )
        message = body.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderError("PROVIDER_BAD_RESPONSE", f"provider {self.name} response missing message content")
        return message["content"]


class StaticProvider:
    """Small deterministic provider for tests; no network and local by classification."""

    external: bool = False

    def __init__(self, name: str = "static", reply: str = "ok", *, model: str = "static-1") -> None:
        self.name = str(name)
        self.model = model
        self.reply = str(reply)
        self.calls: list[dict] = []

    def complete(self, messages: list[dict], *, max_tokens: int, model: str | None = None) -> str:
        self.calls.append({"messages": [dict(m) for m in messages if isinstance(m, dict)],
                           "max_tokens": max_tokens, "model": model or self.model})
        return self.reply


__all__ = [
    "AnthropicProvider",
    "MAX_RESPONSE_BYTES",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "ProviderError",
    "StaticProvider",
]
