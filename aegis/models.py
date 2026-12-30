"""Shared domain models and primitives for AEGIS v1.0.

This module is the single source of truth for cross-module data shapes.
Every module in the package imports its types from here.  Stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0"
POLICY_VERSION = "gate-v1"

# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _base32(data: bytes, length: int) -> str:
    value = int.from_bytes(data, "big")
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def new_id(prefix: str) -> str:
    """Time-sortable, prefixed identifier (ULID-like, 26 Crockford chars)."""
    ts = int(time.time() * 1000)
    return f"{prefix}_{_base32(ts.to_bytes(6, 'big') + secrets.token_bytes(10), 26)}"


def utc_now() -> str:
    """UTC timestamp, ISO-8601 with millisecond precision and trailing Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp must be a non-empty string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON used for hashing and signatures."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(data: bytes | str) -> str:
    return "sha256:" + sha256_hex(data)


def _plain(obj: Any) -> Any:
    """Recursively convert dataclasses / enums into JSON-safe plain values."""
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "to_dict") and not isinstance(obj, type):
        return obj.to_dict()
    if isinstance(obj, dict):
        return {str(k): _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_plain(v) for v in obj]
    return obj


# ---------------------------------------------------------------------------
# Enumerations (string constants; compare with == "ALLOW" etc.)
# ---------------------------------------------------------------------------


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class RiskTier(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"


RISK_ORDER = {RiskTier.R0.value: 0, RiskTier.R1.value: 1, RiskTier.R2.value: 2, RiskTier.R3.value: 3, RiskTier.R4.value: 4}


class ProofLevel(str, Enum):
    OBSERVED = "OBSERVED"
    CORROBORATED = "CORROBORATED"
    REPRODUCED = "REPRODUCED"
    IMPACT_DEMONSTRATED = "IMPACT_DEMONSTRATED"


PROOF_ORDER = {
    ProofLevel.OBSERVED.value: 0,
    ProofLevel.CORROBORATED.value: 1,
    ProofLevel.REPRODUCED.value: 2,
    ProofLevel.IMPACT_DEMONSTRATED.value: 3,
}


class FindingStatus(str, Enum):
    DRAFT = "DRAFT"
    TRIAGE = "TRIAGE"
    VALIDATED = "VALIDATED"
    FIX_READY = "FIX_READY"
    RETEST_REQUIRED = "RETEST_REQUIRED"
    FIXED = "FIXED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    CANNOT_CONFIRM = "CANNOT_CONFIRM"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class RunStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"
    DENIED = "DENIED"


class ObjectiveStatus(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    DONE = "DONE"
    BLOCKED = "BLOCKED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"


class ExecutionStatus(str, Enum):
    EXECUTED = "executed"
    DENIED = "denied"
    PENDING_APPROVAL = "pending_approval"
    ERROR = "error"


# Exit codes shared by CLI and runner.
# Precedence when several apply: INFRA > POLICY > CANCELLED > PAUSED > INCOMPLETE > FINDINGS > CLEAN.
EXIT_CLEAN = 0
EXIT_INFRA = 1
EXIT_FINDINGS = 2
EXIT_POLICY = 3
EXIT_CANCELLED = 4
EXIT_INVALID = 5
EXIT_INCOMPLETE = 6
EXIT_PAUSED = 7

# Coverage ledger vocabulary.
COVERAGE_STATES = ("covered", "blocked", "skipped", "attempted", "untested")
TERMINAL_COVERAGE_STATES = ("covered", "blocked", "skipped")
COVERAGE_DIRECTIONS = ("source_review", "passive_http")

# Canonical event types (append-only event log).
EVENT_TYPES = (
    "run.created",
    "run.completed",
    "run.paused",
    "run.cancelled",
    "run.failed",
    "objective.started",
    "objective.completed",
    "objective.blocked",
    "action.decision.recorded",
    "action.executed",
    "action.failed",
    "approval.created",
    "approval.consumed",
    "finding.created",
    "finding.transitioned",
    "finding.rediscovered",
    "supervisor.intervention",
    # v1.0 additions
    "run.started",
    "finding.proof_upgraded",
    "remediation.created",
    "remediation.verified",
    "remediation.rejected",
    "pr.draft_created",
    "retest.started",
    "retest.completed",
    "memory.created",
    "memory.retrieved",
    "model.called",
    "model.failed",
    "sandbox.created",
    "sandbox.destroyed",
    "skill.loaded",
    "auth.login",
    "auth.failed",
    "watch.tick",
    "outbox.published",
    "job.queued",
    "job.completed",
    "job.failed",
    # v2 Wave 3 additions (ADR-0014)
    "goal.created",
    "goal.updated",
    "goal.completed",
    "goal.failed",
    "intent.created",
    "intent.claimed",
    "intent.completed",
    "intent.failed",
    "intent.released",
    "fact.recorded",
    "frontier.updated",
    "memory.invalidated",
    "embedding.reindexed",
    "proxy.receipt",
    "browser.session.started",
    "browser.session.ended",
)

# v2 Wave 3 planner vocabulary (ADR-0014).
GOAL_STATUSES = (
    "PENDING",
    "ACTIVE",
    "BLOCKED",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
)
INTENT_STATUSES = (
    "PENDING",
    "CLAIMED",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "BLOCKED",
    "CANCELLED",
)
FACT_KINDS = (
    "observation",
    "asset",
    "endpoint",
    "finding",
    "coverage",
    "blocked",
    "note",
)

# Finding statuses that count as confirmed (validated or beyond).
CONFIRMED_STATUSES = ("VALIDATED", "FIX_READY", "RETEST_REQUIRED", "FIXED")

PROOF_LEVELS = (
    ProofLevel.OBSERVED.value,
    ProofLevel.CORROBORATED.value,
    ProofLevel.REPRODUCED.value,
    ProofLevel.IMPACT_DEMONSTRATED.value,
)

REMEDIATION_STATUSES = (
    "DRAFT",
    "GENERATED",
    "VERIFIED",
    "REJECTED",
    "PUBLISHED",
    "FAILED",
)


# ---------------------------------------------------------------------------
# RoE - Rules of Engagement
# ---------------------------------------------------------------------------


@dataclass
class RoE:
    engagement_id: str
    revision: int = 1
    tenant_id: str = "default"
    assets_include: list[str] = field(default_factory=list)
    assets_exclude: list[str] = field(default_factory=list)
    starts_at: str = ""
    ends_at: str = ""
    maximum_risk: str = RiskTier.R1.value
    allowed_tools: list[str] = field(default_factory=lambda: ["source.list", "source.read", "code.scan"])
    max_requests_per_host_per_minute: int = 30
    max_requests_per_run: int = 200
    max_task_tokens: int = 250000
    max_wall_minutes: int = 45
    max_cost_usd: float = 5.0
    synthetic_data_only: bool = True
    raw_evidence_retention_days: int = 30
    external_model_content: str = "redacted"
    status: str = "DRAFT"  # DRAFT | APPROVED | REVOKED
    approved_by: str | None = None
    approved_at: str | None = None
    signature: str | None = None
    revoked_by: str | None = None
    revoked_at: str | None = None
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "tenant_id": self.tenant_id,
            "revision": self.revision,
            "status": self.status,
            "assets": {"include": list(self.assets_include), "exclude": list(self.assets_exclude)},
            "window": {"starts_at": self.starts_at, "ends_at": self.ends_at},
            "permissions": {
                "maximum_risk": self.maximum_risk,
                "allowed_tools": list(self.allowed_tools),
                "max_requests_per_host_per_minute": self.max_requests_per_host_per_minute,
                "max_requests_per_run": self.max_requests_per_run,
                "max_task_tokens": self.max_task_tokens,
                "max_wall_minutes": self.max_wall_minutes,
                "max_cost_usd": self.max_cost_usd,
            },
            "data_policy": {
                "synthetic_data_only": self.synthetic_data_only,
                "raw_evidence_retention_days": self.raw_evidence_retention_days,
                "external_model_content": self.external_model_content,
            },
            "approval": {
                "approved_by": self.approved_by,
                "approved_at": self.approved_at,
                "signature": self.signature,
                "revoked_by": self.revoked_by,
                "revoked_at": self.revoked_at,
            },
        }

    @classmethod
    def from_dict(cls, data: dict) -> "RoE":
        assets = data.get("assets") or {}
        window = data.get("window") or {}
        perms = data.get("permissions") or {}
        policy = data.get("data_policy") or {}
        approval = data.get("approval") or {}
        return cls(
            engagement_id=data["engagement_id"],
            revision=int(data.get("revision", 1)),
            tenant_id=data.get("tenant_id", "default"),
            assets_include=list(assets.get("include") or []),
            assets_exclude=list(assets.get("exclude") or []),
            starts_at=window.get("starts_at", ""),
            ends_at=window.get("ends_at", ""),
            maximum_risk=perms.get("maximum_risk", RiskTier.R1.value),
            allowed_tools=list(perms.get("allowed_tools") or []),
            max_requests_per_host_per_minute=int(perms.get("max_requests_per_host_per_minute", 30)),
            max_requests_per_run=int(perms.get("max_requests_per_run", 200)),
            max_task_tokens=int(perms.get("max_task_tokens", 250000)),
            max_wall_minutes=int(perms.get("max_wall_minutes", 45)),
            max_cost_usd=float(perms.get("max_cost_usd", 5.0)),
            synthetic_data_only=bool(policy.get("synthetic_data_only", True)),
            raw_evidence_retention_days=int(policy.get("raw_evidence_retention_days", 30)),
            external_model_content=policy.get("external_model_content", "redacted"),
            status=data.get("status", "DRAFT"),
            approved_by=approval.get("approved_by"),
            approved_at=approval.get("approved_at"),
            signature=approval.get("signature"),
            revoked_by=approval.get("revoked_by"),
            revoked_at=approval.get("revoked_at"),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )


# ---------------------------------------------------------------------------
# Engagement / assets / workflow
# ---------------------------------------------------------------------------


@dataclass
class Engagement:
    engagement_id: str
    name: str
    description: str
    environment: str = "lab"  # lab | staging
    tenant_id: str = "default"
    status: str = "ACTIVE"
    created_by: str = "operator"
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Asset:
    asset_id: str
    engagement_id: str
    tenant_id: str
    kind: str  # repo | host | url
    identifier: str  # e.g. "repo:local/vulnlab", "127.0.0.1"
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Objective:
    objective_id: str
    tenant_id: str
    engagement_id: str
    run_id: str
    role: str  # recon | code_auditor | web_tester | verifier | reporter
    title: str
    description: str
    status: str = ObjectiveStatus.PENDING.value
    depends_on: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Intent:
    intent_id: str
    tenant_id: str
    engagement_id: str
    objective_id: str
    tool: str
    description: str
    status: str = "PENDING"
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION
    # v2 Wave 3 additive fields (ADR-0014). All default so v1.0 callers stay valid.
    goal_id: str = ""
    kind: str = ""
    parameters: dict = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    lease_owner: str | None = None
    lease_expires_at: str | None = None
    fence_token: int = 0
    attempts: int = 0
    max_attempts: int = 3
    priority: int = 0
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "Intent":
        return cls(
            intent_id=data["intent_id"],
            tenant_id=data.get("tenant_id", "default"),
            engagement_id=data["engagement_id"],
            objective_id=data.get("objective_id", ""),
            tool=data.get("tool", ""),
            description=data.get("description", ""),
            status=data.get("status", "PENDING"),
            created_at=data.get("created_at", utc_now()),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
            goal_id=data.get("goal_id", ""),
            kind=data.get("kind", ""),
            parameters=dict(data.get("parameters") or {}),
            depends_on=list(data.get("depends_on") or []),
            lease_owner=data.get("lease_owner"),
            lease_expires_at=data.get("lease_expires_at"),
            fence_token=int(data.get("fence_token", 0)),
            attempts=int(data.get("attempts", 0)),
            max_attempts=int(data.get("max_attempts", 3)),
            priority=int(data.get("priority", 0)),
            updated_at=data.get("updated_at", data.get("created_at", utc_now())),
        )


@dataclass
class Goal:
    """Durable engagement goal. Never authoritative for scope or findings."""

    goal_id: str
    tenant_id: str
    engagement_id: str
    run_id: str
    title: str
    description: str = ""
    status: str = "PENDING"
    status_reason: str = ""
    created_by: str = "system"
    evidence_refs: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "Goal":
        return cls(
            goal_id=data["goal_id"],
            tenant_id=data.get("tenant_id", "default"),
            engagement_id=data["engagement_id"],
            run_id=data.get("run_id", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            status=data.get("status", "PENDING"),
            status_reason=data.get("status_reason", ""),
            created_by=data.get("created_by", "system"),
            evidence_refs=list(data.get("evidence_refs") or []),
            created_at=data.get("created_at", utc_now()),
            updated_at=data.get("updated_at", utc_now()),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )


@dataclass
class EvidenceLink:
    """Fact-to-evidence link with action lineage. Never a trust grant."""

    fact_id: str
    evidence_id: str
    action_id: str
    tenant_id: str
    engagement_id: str
    sha256: str = ""
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Fact:
    """Durable observation with mandatory action and evidence lineage."""

    fact_id: str
    tenant_id: str
    engagement_id: str
    goal_id: str
    intent_id: str
    action_id: str
    kind: str
    statement: str
    asset: str = ""
    data: dict = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    provenance: dict = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "Fact":
        return cls(
            fact_id=data["fact_id"],
            tenant_id=data.get("tenant_id", "default"),
            engagement_id=data["engagement_id"],
            goal_id=data.get("goal_id", ""),
            intent_id=data.get("intent_id", ""),
            action_id=data.get("action_id", ""),
            kind=data.get("kind", "observation"),
            statement=data.get("statement", ""),
            asset=data.get("asset", ""),
            data=dict(data.get("data") or {}),
            evidence_refs=list(data.get("evidence_refs") or []),
            provenance=dict(data.get("provenance") or {}),
            created_at=data.get("created_at", utc_now()),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )


@dataclass
class AssetAnchor:
    """Exploration anchor attached to an asset and evidence."""

    anchor_id: str
    tenant_id: str
    engagement_id: str
    asset: str
    anchor: str
    kind: str = "asset"
    evidence_refs: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class EmbeddingIndex:
    """Version record for an embedding provider/model used by memory."""

    embedding_version: str
    model: str
    dimensions: int
    provider: str = "hashed"
    status: str = "active"
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Action:
    id: str
    tenant_id: str
    engagement_id: str
    objective_id: str
    intent_id: str
    tool: str
    parameters: dict
    actor: str
    created_at: str = field(default_factory=utc_now)
    agent_risk_hint: str | None = None
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Observation:
    observation_id: str
    tenant_id: str
    engagement_id: str
    objective_id: str
    action_id: str
    asset: str
    kind: str
    summary: str
    data: dict = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


# ---------------------------------------------------------------------------
# Tools, policy, approvals, execution
# ---------------------------------------------------------------------------


@dataclass
class ToolManifest:
    name: str
    version: str
    description: str
    risk_tier: str
    permissions: list[str]
    input_schema: dict = field(default_factory=dict)
    resource_ceiling: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class Approval:
    approval_id: str
    engagement_id: str
    action_hash: str
    roe_revision: int
    approved_by: str
    tenant_id: str = "default"
    created_at: str = field(default_factory=utc_now)
    expires_at: str = ""
    strength: str = "standard"  # standard | strong
    consumed_at: str | None = None
    key_id: str | None = None
    signature: str | None = None  # hmac-sha256:<hex> over the canonical approval body
    schema_version: str = SCHEMA_VERSION

    def body_dict(self) -> dict:
        """Canonical body that is signed. Excludes signature and consumed_at."""
        return {
            "approval_id": self.approval_id,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "action_hash": self.action_hash,
            "roe_revision": self.roe_revision,
            "approved_by": self.approved_by,
            "strength": self.strength,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "key_id": self.key_id,
            "schema_version": self.schema_version,
        }

    def is_active(self, now: str) -> bool:
        if self.consumed_at is not None:
            return False
        try:
            return parse_ts(self.expires_at) > parse_ts(now)
        except ValueError:
            return False

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class BudgetState:
    started_at: str = field(default_factory=utc_now)
    total_requests: int = 0
    host_request_times: dict[str, list[float]] = field(default_factory=dict)
    tokens_used: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "BudgetState":
        state = cls(started_at=data.get("started_at") or utc_now())
        state.total_requests = int(data.get("total_requests", 0))
        state.host_request_times = {
            str(k): [float(t) for t in v] for k, v in (data.get("host_request_times") or {}).items()
        }
        state.tokens_used = int(data.get("tokens_used", 0))
        state.cost_usd = float(data.get("cost_usd", 0.0))
        return state


@dataclass
class PolicyRequest:
    action: Action
    tool: ToolManifest | None
    roe: RoE
    roe_verified: bool
    approvals: list[Approval] = field(default_factory=list)
    budget: BudgetState = field(default_factory=BudgetState)
    kill_switch: bool = False
    now: str = field(default_factory=utc_now)
    policy_version: str = POLICY_VERSION
    # Count of stored approvals for this engagement + action hash whose signature
    # or RoE revision did not verify. Non-zero adds APPROVAL_INVALID.
    invalid_approval_count: int = 0


@dataclass
class PolicyDecision:
    decision: str
    reason_codes: list[str]
    action_hash: str
    roe_revision: int
    policy_version: str = POLICY_VERSION
    decided_at: str = field(default_factory=utc_now)
    approval_id: str | None = None
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class ExecutionResult:
    action_id: str
    status: str
    decision: PolicyDecision
    output: dict | None = None
    evidence_id: str | None = None
    error: str | None = None
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class SupervisionDecision:
    terminate: bool
    reason: str | None
    duplicate_count: int = 0
    intervention: str | None = None
    fingerprint: str = ""

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


# ---------------------------------------------------------------------------
# Evidence / findings / runs
# ---------------------------------------------------------------------------


@dataclass
class EvidenceArtifact:
    evidence_id: str
    tenant_id: str
    engagement_id: str
    kind: str
    media_type: str
    size_bytes: int
    sha256: str
    redacted_sha256: str
    redacted: bool
    actor: str
    created_at: str = field(default_factory=utc_now)
    source: dict = field(default_factory=dict)
    encrypted: bool = False
    encryption: str = ""
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceArtifact":
        return cls(
            evidence_id=data["evidence_id"],
            tenant_id=data.get("tenant_id", "default"),
            engagement_id=data["engagement_id"],
            kind=data.get("kind", "artifact"),
            media_type=data.get("media_type", "application/octet-stream"),
            size_bytes=int(data.get("size_bytes", 0)),
            sha256=data["sha256"],
            redacted_sha256=data.get("redacted_sha256", data["sha256"]),
            redacted=bool(data.get("redacted", False)),
            actor=data.get("actor", "unknown"),
            created_at=data.get("created_at", utc_now()),
            source=dict(data.get("source") or {}),
            encrypted=bool(data.get("encrypted", False)),
            encryption=str(data.get("encryption") or ""),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )


@dataclass
class Finding:
    finding_id: str
    tenant_id: str
    engagement_id: str
    title: str
    severity: str
    status: str
    vulnerability_class: str
    asset: str
    description: str
    evidence_refs: list[str]
    proof_level: str
    created_by: str
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    location: dict = field(default_factory=dict)
    remediation: str = ""
    dedup_key: str = ""
    discovered_run_id: str | None = None
    validated_run_id: str | None = None
    validated_by: str | None = None
    retest_run_id: str | None = None
    verification_evidence_refs: list[str] = field(default_factory=list)
    discovery_environment_digest: str | None = None
    retest_environment_digest: str | None = None
    history: list[dict] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class RunEvent:
    event_id: str
    engagement_id: str
    type: str
    occurred_at: str = field(default_factory=utc_now)
    tenant_id: str = "default"
    objective_id: str | None = None
    intent_id: str | None = None
    action_id: str | None = None
    actor: dict = field(default_factory=lambda: {"kind": "system", "id": "aegis"})
    trace_id: str = ""
    payload: dict = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class ScopeResult:
    allowed: bool
    target_kind: str  # repo | host | url | unknown
    target: str
    reason_code: str | None = None  # OUT_OF_SCOPE | ASSET_EXCLUDED | MALFORMED_TARGET
    matched_pattern: str | None = None
    host: str | None = None

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


@dataclass
class EgressDecision:
    allowed: bool
    reason_code: str | None
    url: str
    host: str | None = None
    port: int | None = None
    resolved_ips: list[str] = field(default_factory=list)
    pinned_ip: str | None = None
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return _plain(self.__dict__)


# Store collection names used across modules.
COLLECTIONS = (
    "engagements",
    "roes",
    "assets",
    "objectives",
    "intents",
    "actions",
    "decisions",
    "approvals",
    "observations",
    "evidence",
    "findings",
    "coverage",
    "runs",
    "approvals_audit",
    # v1.0 additions
    "remediations",
    "jobs",
    "outbox",
    "memories",
    "skills",
    "graph",
    "sessions",
    "watches",
    # v2 Wave 3 additions (ADR-0014)
    "goals",
    "facts",
    "evidence_links",
    "anchors",
    "intent_executions",
    "embedding_index",
    "proxy_receipts",
    "browser_events",
)
