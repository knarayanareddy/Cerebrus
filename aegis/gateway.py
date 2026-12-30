"""Optional model gateway: tiers, ordered failover, circuit breakers, budgets.

No built-in deterministic agent calls the gateway.  It exists for optional
LLM-backed specialists.  Providers are injected; real HTTP providers live in
``aegis.providers``.  The gateway redacts message content before any provider
sees it unless the caller explicitly allows unredacted content.
"""
from __future__ import annotations

import inspect
import os
from typing import Any, Callable, Protocol, runtime_checkable

from aegis.models import utc_now
from aegis.redaction import redact_text, truncate_text

TIERS = ("HIGH", "MID", "LOW")


class SummarizationError(ValueError):
    """ChainAST summarization failure with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")


class ProviderUnavailable(Exception):
    """Raised when no configured provider can serve a request."""


@runtime_checkable
class Provider(Protocol):
    name: str

    def complete(self, messages: list[dict], *, max_tokens: int) -> str:  # pragma: no cover - protocol
        ...


def _estimate_tokens(messages: list[dict], output: str) -> int:
    chars = len(output)
    for message in messages or []:
        if isinstance(message, dict):
            chars += len(str(message.get("content", "")))
    return max(1, chars // 4)


def _redact_content(value: Any) -> tuple[Any, bool]:
    """Redact string content recursively without mutating the input."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        changed = False
        out: list[Any] = []
        for item in value:
            new_item, item_changed = _redact_content(item)
            out.append(new_item)
            changed = changed or item_changed
        return out, changed
    if isinstance(value, dict):
        changed = False
        out_dict: dict[str, Any] = {}
        for key, item in value.items():
            new_item, item_changed = _redact_content(item)
            out_dict[key] = new_item
            changed = changed or item_changed
        return out_dict, changed
    return value, False


def _redact_messages(messages: list[dict]) -> tuple[list[dict], bool]:
    """Return copied messages with content redacted.  Never mutates the caller's list."""
    copied: list[dict] = []
    changed = False
    for message in messages:
        if not isinstance(message, dict):
            copied.append(message)
            continue
        item = dict(message)
        if "content" in item:
            new_content, item_changed = _redact_content(item["content"])
            item["content"] = new_content
            changed = changed or item_changed
        copied.append(item)
    return copied, changed


def _supports_model(provider: Any) -> bool:
    try:
        sig = inspect.signature(provider.complete)
    except (TypeError, ValueError):
        return False
    if "model" in sig.parameters:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


def _provider_is_external(provider: Any) -> bool:
    """Return True when a provider is remote/external.

    A custom provider without an explicit ``external`` boolean is treated as
    external (fail closed) whenever the RoE content policy is active.
    """
    value = getattr(provider, "external", None)
    if isinstance(value, bool):
        return value
    return True


def _policy_value(roe_or_policy: Any) -> Any:
    """Extract the ``external_model_content`` policy value, or an invalid marker."""
    if isinstance(roe_or_policy, str):
        return roe_or_policy
    if isinstance(roe_or_policy, dict):
        value = roe_or_policy.get("external_model_content")
        return value if isinstance(value, str) else "__invalid__"
    value = getattr(roe_or_policy, "external_model_content", None)
    return value if isinstance(value, str) else "__invalid__"


class ModelGateway:
    """Route tiered model calls to providers with failover and caps.

    ``providers`` maps a name to a Provider.  ``tier_map`` maps a tier name
    (HIGH/MID/LOW, case-insensitive) to an ordered list of provider names or
    ``"provider:model"`` pins.  A provider that raises ``max_failures`` times
    opens its circuit breaker until ``reset_breakers()`` is called.
    """

    def __init__(
        self,
        tier_map: dict[str, list[str]] | None = None,
        providers: dict[str, Provider] | None = None,
        *,
        max_failures: int = 2,
        cost_per_1k_tokens: dict[str, float] | None = None,
        max_tokens_total: int | None = None,
        max_cost_usd: float | None = None,
        audit: Callable[[dict], None] | None = None,
        redact: bool = True,
        allow_unredacted: bool = False,
        now_fn: Callable[[], str] | None = None,
        external_model_content: str | None = None,
    ) -> None:
        self.providers: dict[str, Provider] = dict(providers or {})
        self.max_failures = max(1, int(max_failures))
        if tier_map is None:
            default_order = list(self.providers)
            self.tier_map: dict[str, list[str]] = {tier: list(default_order) for tier in TIERS}
        else:
            self.tier_map = {
                str(tier).upper(): [str(name) for name in names] for tier, names in tier_map.items()
            }
        self._failures: dict[str, int] = {}
        self._open: set[str] = set()
        self.usage: list[dict] = []
        self.cost_per_1k_tokens: dict[str, float] = dict(cost_per_1k_tokens or {})
        if max_tokens_total is not None and (isinstance(max_tokens_total, bool) or max_tokens_total < 0):
            raise ValueError("max_tokens_total must be a non-negative integer")
        if max_cost_usd is not None and (isinstance(max_cost_usd, bool) or max_cost_usd < 0):
            raise ValueError("max_cost_usd must be a non-negative number")
        self.max_tokens_total = max_tokens_total
        self.max_cost_usd = max_cost_usd
        self.audit = audit
        self.redact = bool(redact)
        self.allow_unredacted = bool(allow_unredacted)
        self._now_fn = now_fn
        # None keeps legacy library behavior (no RoE policy).  Production entry
        # points (CLI, workers, specialists) always set the approved RoE policy.
        self.external_model_content: str | None = external_model_content

    def apply_roe(self, roe_or_policy: Any) -> "ModelGateway":
        """Bind the gateway to a RoE's ``external_model_content`` data policy.

        Accepts a RoE-like object, a mapping, or a policy string.  An unknown or
        missing value becomes an invalid policy so every provider call is denied
        (fail closed) instead of silently falling back to legacy behavior.
        """
        value = _policy_value(roe_or_policy)
        self.external_model_content = value if isinstance(value, str) else "__invalid__"
        return self

    # -- circuit breaker -----------------------------------------------------

    def is_open(self, provider_name: str) -> bool:
        return provider_name in self._open

    def failures(self, provider_name: str) -> int:
        return self._failures.get(provider_name, 0)

    def reset_breakers(self) -> None:
        self._failures.clear()
        self._open.clear()

    def _record_failure(self, provider_name: str) -> None:
        count = self._failures.get(provider_name, 0) + 1
        self._failures[provider_name] = count
        if count >= self.max_failures:
            self._open.add(provider_name)

    # -- costs and audit -----------------------------------------------------

    def _rate(self, provider_name: str, model: str | None) -> float:
        if model:
            pinned = f"{provider_name}:{model}"
            if pinned in self.cost_per_1k_tokens:
                return float(self.cost_per_1k_tokens[pinned])
        if provider_name in self.cost_per_1k_tokens:
            return float(self.cost_per_1k_tokens[provider_name])
        return float(self.cost_per_1k_tokens.get("default", 0.0))

    def _now(self) -> str:
        if self._now_fn is not None:
            try:
                return str(self._now_fn())
            except Exception:
                pass
        return utc_now()

    def _emit_audit(self, entry: dict) -> None:
        if self.audit is None:
            return
        try:
            self.audit(dict(entry))
        except Exception:
            # Auditing must never break routing or leak an exception to callers.
            pass

    def _budget_exceeded(self) -> bool:
        if self.max_tokens_total is not None and self.tokens_used >= self.max_tokens_total:
            return True
        if self.max_cost_usd is not None and self.cost_usd >= self.max_cost_usd:
            return True
        return False

    # -- API -----------------------------------------------------------------

    def complete(self, tier: str, messages: list[dict], *, max_tokens: int = 1024,
                 model: str | None = None) -> str:
        """Return model text, or raise ProviderUnavailable (fail closed)."""
        tier_name = str(tier).upper()
        if tier_name not in self.tier_map:
            raise ProviderUnavailable(f"unknown tier: {tier}")
        if not isinstance(messages, list) or not messages:
            raise ProviderUnavailable("messages must be a non-empty list")
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise ProviderUnavailable("max_tokens must be a positive integer")
        if model is not None and (not isinstance(model, str) or not model.strip()):
            raise ProviderUnavailable("model pin must be a non-empty string")
        if self._budget_exceeded():
            self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": None,
                              "attempts": 0, "tokens_estimated": 0, "cost_usd": 0.0,
                              "ok": False, "error": "BUDGET_EXCEEDED", "at": self._now()})
            raise ProviderUnavailable("BUDGET_EXCEEDED")

        policy = self.external_model_content
        if policy is not None and policy not in ("redacted", "none"):
            self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": None,
                              "attempts": 0, "tokens_estimated": 0, "cost_usd": 0.0,
                              "ok": False, "error": "MODEL_CONTENT_POLICY_DENIED",
                              "at": self._now()})
            raise ProviderUnavailable("MODEL_CONTENT_POLICY_DENIED")

        # With an active RoE policy, redaction is mandatory for every provider;
        # allow_unredacted/redact=False cannot weaken a signed data policy.
        should_redact = True if policy is not None else (self.redact and not self.allow_unredacted)
        if should_redact:
            outgoing, was_redacted = _redact_messages(messages)
        else:
            outgoing = [dict(m) if isinstance(m, dict) else m for m in messages]
            was_redacted = False

        attempts = 0
        policy_denied = 0
        errors: list[str] = []
        for entry in self.tier_map[tier_name]:
            name, _, pin_model = entry.partition(":")
            provider = self.providers.get(name)
            if provider is None:
                errors.append(f"{name}: not configured")
                continue
            if policy == "none" and _provider_is_external(provider):
                policy_denied += 1
                errors.append(f"{name}: MODEL_CONTENT_POLICY_DENIED")
                continue
            if self.is_open(name):
                errors.append(f"{name}: circuit open")
                continue
            attempts += 1
            effective_model = model if model is not None else (pin_model or None)
            try:
                if effective_model is not None:
                    if _supports_model(provider):
                        text = provider.complete(outgoing, max_tokens=max_tokens, model=effective_model)
                    else:
                        text = provider.complete(outgoing, max_tokens=max_tokens)
                else:
                    text = provider.complete(outgoing, max_tokens=max_tokens)
                if not isinstance(text, str):
                    raise TypeError("provider returned non-string output")
            except Exception as exc:  # provider failure: try the next one
                self._record_failure(name)
                code = str(getattr(exc, "code", "") or type(exc).__name__)
                errors.append(f"{name}: {type(exc).__name__}")
                self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": name,
                                  "model": effective_model, "attempts": attempts,
                                  "tokens_estimated": 0, "cost_usd": 0.0, "ok": False,
                                  "error": code, "at": self._now()})
                continue

            tokens = _estimate_tokens(outgoing, text)
            rate = self._rate(name, effective_model)
            cost = round((tokens / 1000.0) * rate, 8)
            usage_entry = {
                "tier": tier_name,
                "provider": name,
                "attempts": attempts,
                "tokens_estimated": tokens,
                "model": effective_model,
                "cost_usd": cost,
                "redacted": was_redacted or should_redact,
            }
            self.usage.append(usage_entry)
            self._emit_audit({"event": "model.called", "tier": tier_name, "provider": name,
                              "model": effective_model, "attempts": attempts,
                              "tokens_estimated": tokens, "cost_usd": cost, "ok": True,
                              "error": None, "at": self._now()})
            if self._budget_exceeded():
                self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": name,
                                  "model": effective_model, "attempts": attempts,
                                  "tokens_estimated": tokens, "cost_usd": cost, "ok": False,
                                  "error": "BUDGET_EXCEEDED", "at": self._now()})
                raise ProviderUnavailable("BUDGET_EXCEEDED")
            return text

        if policy_denied > 0 and attempts == 0:
            self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": None,
                              "attempts": 0, "tokens_estimated": 0, "cost_usd": 0.0,
                              "ok": False, "error": "MODEL_CONTENT_POLICY_DENIED",
                              "at": self._now()})
            raise ProviderUnavailable("MODEL_CONTENT_POLICY_DENIED")
        self._emit_audit({"event": "model.failed", "tier": tier_name, "provider": None,
                          "attempts": attempts, "tokens_estimated": 0, "cost_usd": 0.0,
                          "ok": False, "error": "NO_PROVIDER", "at": self._now()})
        raise ProviderUnavailable(
            f"no provider available for tier {tier_name} (attempts={attempts}; {'; '.join(errors) or 'none configured'})"
        )

    @property
    def tokens_used(self) -> int:
        return sum(int(item.get("tokens_estimated", 0)) for item in self.usage)

    @property
    def tokens_estimated(self) -> int:
        return self.tokens_used

    @property
    def cost_usd(self) -> float:
        return round(sum(float(item.get("cost_usd", 0.0) or 0.0) for item in self.usage), 8)


def _build_env_providers(env: dict[str, str]) -> dict[str, Provider]:
    """Create providers from environment variables.  No network calls are made."""
    from aegis.providers import AnthropicProvider, OllamaProvider, OpenAICompatibleProvider

    providers: dict[str, Provider] = {}
    openai_key = env.get("OPENAI_API_KEY")
    openai_model = env.get("OPENAI_MODEL") or "gpt-4o-mini"
    if openai_key:
        try:
            providers["openai"] = OpenAICompatibleProvider(
                "openai",
                model=openai_model,
                api_key=openai_key,
                base_url=env.get("OPENAI_BASE_URL") or "https://api.openai.com/v1",
            )
        except Exception:
            pass
    anthropic_key = env.get("ANTHROPIC_API_KEY")
    anthropic_model = env.get("ANTHROPIC_MODEL") or "claude-3-5-sonnet-latest"
    if anthropic_key:
        try:
            providers["anthropic"] = AnthropicProvider(
                "anthropic",
                model=anthropic_model,
                api_key=anthropic_key,
                base_url=env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com",
            )
        except Exception:
            pass
    ollama_model = env.get("OLLAMA_MODEL")
    if ollama_model:
        try:
            providers["ollama"] = OllamaProvider(
                "ollama",
                model=ollama_model,
                base_url=env.get("OLLAMA_HOST") or "http://127.0.0.1:11434",
            )
        except Exception:
            pass
    return providers


def gateway_from_env(
    env: dict[str, str] | None = None,
    *,
    external_model_content: str | None = None,
) -> ModelGateway | None:
    """Build a gateway from environment configuration, or None if nothing is set.

    Recognized variables: ``AEGIS_PROVIDER_HIGH/MID/LOW`` (comma-separated
    ``provider[:model]`` pins), ``OPENAI_API_KEY``, ``OPENAI_MODEL``,
    ``OPENAI_BASE_URL``, ``ANTHROPIC_API_KEY``, ``ANTHROPIC_MODEL``,
    ``ANTHROPIC_BASE_URL``, ``OLLAMA_MODEL``, ``OLLAMA_HOST``.  Construction
    performs no network calls.  Pass the approved RoE's
    ``external_model_content`` value to enforce its data-handling policy.
    """
    source = dict(os.environ if env is None else env)
    providers = _build_env_providers(source)
    tier_names = ("HIGH", "MID", "LOW")
    tier_map: dict[str, list[str]] = {}
    any_tier_config = False
    default_order = list(providers)
    for tier in tier_names:
        raw = str(source.get(f"AEGIS_PROVIDER_{tier}", "")).strip()
        if not raw:
            tier_map[tier] = list(default_order)
            continue
        any_tier_config = True
        entries: list[str] = []
        for item in raw.split(","):
            entry = item.strip()
            if not entry:
                continue
            name = entry.partition(":")[0]
            if name in providers:
                entries.append(entry)
        # An explicit tier configuration never silently falls back to other
        # providers; unknown or unconfigured names leave that tier empty.
        tier_map[tier] = entries
    if not providers and not any_tier_config:
        return None
    if not providers:
        # Tier variables referenced names without credentials; nothing usable.
        return None
    return ModelGateway(
        tier_map=tier_map,
        providers=providers,
        external_model_content=external_model_content,
    )


def _ast_safe(value: Any, limit: int = 240) -> str:
    text, _ = redact_text("" if value is None else str(value))
    text = "".join(ch for ch in text if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127))
    text = text.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\ufeff", "")
    text = text.replace("<|", "< |").replace("|>", "| >")
    return truncate_text(" ".join(text.split()), limit)


def build_chain_ast(events: list[dict], actions: list[dict] | None = None, *,
                    max_events: int = 20, max_actions: int = 20,
                    max_chars: int = 4000, max_depth: int = 3) -> dict:
    """Bounded, redacted, advisory ChainAST-style summary of an event/action chain.

    The tree has depth at most ``max_depth`` (root -> phase -> leaf).  Every leaf
    cites its source event or action id.  The result is never authoritative and
    never creates state; prompt-injection markers inside events are neutralised.
    """
    if not isinstance(events, list):
        raise SummarizationError("INVALID_EVENTS", "events must be a list")
    if actions is None:
        actions = []
    if not isinstance(actions, list):
        raise SummarizationError("INVALID_ACTIONS", "actions must be a list")
    for name, value in (("max_events", max_events), ("max_actions", max_actions),
                        ("max_chars", max_chars), ("max_depth", max_depth)):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise SummarizationError("INVALID_LIMIT", f"{name} must be a positive integer")
    if max_depth < 2:
        raise SummarizationError("INVALID_LIMIT", "max_depth must be at least 2")
    selected_events = [e for e in events if isinstance(e, dict)][-max_events:]
    selected_actions = [a for a in actions if isinstance(a, dict)][-max_actions:]
    phases: dict[str, dict] = {}
    order: list[str] = []
    event_ids: list[str] = []
    for event in selected_events:
        event_id = _ast_safe(event.get("event_id", ""), 80)
        event_type = _ast_safe(event.get("type", "unknown"), 80) or "unknown"
        occurred = _ast_safe(event.get("occurred_at", ""), 40)
        if event_id:
            event_ids.append(event_id)
        phase_key = event_type.split(".", 1)[0] or "event"
        phase = phases.get(phase_key)
        if phase is None:
            phase = {"node_id": f"phase:{phase_key}", "type": "phase", "label": phase_key,
                     "children": []}
            phases[phase_key] = phase
            order.append(phase_key)
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        summary_bits = [f"{k}={_ast_safe(v, 80)}" for k, v in sorted(payload.items())[:6]]
        label = _ast_safe(f"{occurred} {event_type}", 200)
        if summary_bits:
            label = _ast_safe(label + " " + " ".join(summary_bits), 240)
        leaf = {"node_id": f"event:{event_id or len(phase['children'])}", "type": "event",
                "label": label, "citations": [event_id] if event_id else []}
        if max_depth >= 3:
            phase["children"].append(leaf)
        else:
            phase.setdefault("citations", []).append(event_id)
            phase.setdefault("summary_labels", []).append(label)
    action_nodes: list[dict] = []
    action_ids: list[str] = []
    for action in selected_actions:
        action_id = _ast_safe(action.get("action_id") or action.get("id") or "", 80)
        tool = _ast_safe(action.get("tool", ""), 80)
        status = _ast_safe(action.get("status") or action.get("outcome") or "", 40)
        if action_id:
            action_ids.append(action_id)
        action_nodes.append({
            "node_id": f"action:{action_id or len(action_nodes)}", "type": "action",
            "label": _ast_safe(f"{tool or 'action'} status={status}", 200),
            "citations": [action_id] if action_id else [],
        })
    nodes: list[dict] = []
    for key in order:
        phase = phases[key]
        if max_depth >= 3:
            nodes.append(phase)
            nodes.extend(phase.get("children", []))
        else:
            summaries = phase.get("summary_labels", [])
            label = _ast_safe(" | ".join(summaries), 300) if summaries else f"{len(phase.get('citations', []))} event(s)"
            phase_node = {"node_id": f"phase:{key}", "type": "phase", "label": key,
                          "children": [f"phase-leaf:{key}"]}
            leaf_node = {"node_id": f"phase-leaf:{key}", "type": "leaf",
                         "label": label, "citations": list(phase.get("citations", []))}
            nodes.append(phase_node)
            nodes.append(leaf_node)
    nodes.extend(action_nodes)
    root = {"node_id": "root", "type": "root", "label": "chain",
            "children": [phases[key]["node_id"] for key in order],
            "action_children": [node["node_id"] for node in action_nodes]}
    lines = []
    for key in order:
        phase_nodes = phases[key].get("children") if max_depth >= 3 else []
        if phase_nodes:
            for leaf in phase_nodes:
                cite = leaf["citations"][0] if leaf.get("citations") else ""
                lines.append(f"{key}: {leaf['label']} [{cite}]")
        else:
            for cite in phases[key].get("citations", []):
                lines.append(f"{key}: [{cite}]")
    for node in action_nodes:
        cite = node["citations"][0] if node.get("citations") else ""
        lines.append(f"action: {node['label']} [{cite}]")
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = truncate_text(text, max_chars)
    text, _ = redact_text(text)
    return {
        "root": root,
        "nodes": nodes,
        "event_ids": event_ids,
        "action_ids": action_ids,
        "citations": {"event_ids": list(event_ids), "action_ids": list(action_ids)},
        "event_count": len(selected_events),
        "action_count": len(selected_actions),
        "source_event_count": len(events),
        "source_action_count": len(actions),
        "truncated": len(events) > len(selected_events) or len(actions) > len(selected_actions),
        "text": text,
        "token_estimate": max(1, len(text) // 4),
        "max_depth": max_depth,
        "authoritative": False,
        "untrusted_content": True,
        "advisory": True,
    }


# Roadmap name used by the Wave 3 contract.
summarize_chain_ast = build_chain_ast


class ChainAST:
    """Bounded, redacted, advisory chain summarizer (never authoritative)."""

    def __init__(self, *, max_events: int = 20, max_actions: int = 20,
                 max_chars: int = 4000, max_depth: int = 3) -> None:
        self.max_events = max_events
        self.max_actions = max_actions
        self.max_chars = max_chars
        self.max_depth = max_depth

    def build(self, events: list[dict], actions: list[dict] | None = None) -> dict:
        return build_chain_ast(events, actions, max_events=self.max_events,
                               max_actions=self.max_actions, max_chars=self.max_chars,
                               max_depth=self.max_depth)

    summarize = build


__all__ = [
    "ChainAST",
    "ModelGateway",
    "Provider",
    "ProviderUnavailable",
    "SummarizationError",
    "TIERS",
    "build_chain_ast",
    "gateway_from_env",
    "summarize_chain_ast",
]
