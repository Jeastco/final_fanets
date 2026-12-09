
"""
====================================================================
SAR-Sec FANET
Core Rate Limiting Module
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Purpose:
Control incoming request rates to protect SAR-Sec FANET services.

Features:
    - Token bucket rate-limiting algorithm
    - Thread-safe request processing
    - Per-entity rate limiting
    - Configurable request capacity
    - Temporary blocking after repeated violations
    - Request statistics
    - Administrative reset functionality

Intended components:
    - Authentication Server
    - Ticket Authority
    - Key Management Server
    - Ground Control Station

====================================================================
"""

import logging
import threading
import time

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Optional


logger = logging.getLogger(__name__)


# ================================================================
# EXCEPTIONS
# ================================================================

class RateLimiterError(Exception):
    """Base exception for rate limiter operations."""


class RateLimitExceeded(RateLimiterError):
    """Raised when an entity exceeds its request allowance."""


# ================================================================
# CONFIGURATION
# ================================================================

@dataclass(frozen=True)
class RateLimitConfig:
    """
    Rate limiter configuration.

    capacity:
        Maximum number of tokens available.

    refill_rate:
        Number of tokens restored per second.

    violation_threshold:
        Number of consecutive denied requests before blocking.

    block_duration:
        Duration of temporary blocking in seconds.
    """

    capacity: int = 20

    refill_rate: float = 5.0

    violation_threshold: int = 10

    block_duration: float = 30.0

    def __post_init__(self):
        if self.capacity <= 0:
            raise ValueError("Capacity must be positive.")

        if self.refill_rate <= 0:
            raise ValueError("Refill rate must be positive.")

        if self.violation_threshold <= 0:
            raise ValueError(
                "Violation threshold must be positive."
            )

        if self.block_duration < 0:
            raise ValueError(
                "Block duration cannot be negative."
            )


# ================================================================
# ENTITY RATE-LIMIT STATE
# ================================================================

@dataclass
class EntityRateState:
    """Maintains rate-limiting state for one entity."""

    tokens: float

    last_refill: float

    accepted_requests: int = 0

    rejected_requests: int = 0

    consecutive_violations: int = 0

    blocked_until: float = 0.0

    total_requests: int = 0


# ================================================================
# RATE LIMITER
# ================================================================

class RateLimiter:
    """
    Thread-safe token bucket rate limiter.

    Each entity receives an independent token bucket.

    A request is accepted only when:
        1. The entity is not temporarily blocked.
        2. At least one token is available.

    One token is consumed per accepted request.
    """

    def __init__(
        self,
        config: Optional[RateLimitConfig] = None
    ):
        self.config = config or RateLimitConfig()

        self._states: Dict[str, EntityRateState] = {}

        self._lock = threading.RLock()

        self._global_stats = defaultdict(int)

        logger.info(
            "Rate limiter initialized: capacity=%s, refill_rate=%s",
            self.config.capacity,
            self.config.refill_rate
        )

    # ------------------------------------------------------------
    # ENTITY VALIDATION
    # ------------------------------------------------------------

    @staticmethod
    def _validate_entity(entity_id: str) -> None:
        """Validate entity identity."""

        if not isinstance(entity_id, str) or not entity_id.strip():
            raise ValueError(
                "Entity ID must be a non-empty string."
            )

        if len(entity_id) > 128:
            raise ValueError(
                "Entity ID exceeds maximum length."
            )

    # ------------------------------------------------------------
    # STATE MANAGEMENT
    # ------------------------------------------------------------

    def _get_state(
        self,
        entity_id: str,
        now: float
    ) -> EntityRateState:
        """Get or initialize an entity's rate state."""

        if entity_id not in self._states:

            self._states[entity_id] = EntityRateState(
                tokens=float(self.config.capacity),
                last_refill=now
            )

        return self._states[entity_id]

    # ------------------------------------------------------------
    # TOKEN REFILL
    # ------------------------------------------------------------

    def _refill(
        self,
        state: EntityRateState,
        now: float
    ) -> None:
        """
        Replenish tokens based on elapsed time.

        The token count cannot exceed configured capacity.
        """

        elapsed = max(0.0, now - state.last_refill)

        replenished = (
            elapsed * self.config.refill_rate
        )

        state.tokens = min(
            float(self.config.capacity),
            state.tokens + replenished
        )

        state.last_refill = now

    # ------------------------------------------------------------
    # REQUEST EVALUATION
    # ------------------------------------------------------------

    def allow_request(
        self,
        entity_id: str
    ) -> bool:
        """
        Determine whether an entity may submit a request.

        Returns:
            True: request accepted.
            False: request rejected.
        """

        self._validate_entity(entity_id)

        now = time.monotonic()

        with self._lock:

            state = self._get_state(
                entity_id,
                now
            )

            state.total_requests += 1

            self._global_stats["total_requests"] += 1

            # Check temporary blocking.
            if now < state.blocked_until:

                state.rejected_requests += 1

                self._global_stats["rejected_requests"] += 1

                logger.warning(
                    "Request rejected: entity %s is temporarily blocked.",
                    entity_id
                )

                return False

            # Refill available tokens.
            self._refill(state, now)

            # Check token availability.
            if state.tokens >= 1.0:

                state.tokens -= 1.0

                state.accepted_requests += 1

                state.consecutive_violations = 0

                self._global_stats["accepted_requests"] += 1

                return True

            # Reject request.
            state.rejected_requests += 1

            state.consecutive_violations += 1

            self._global_stats["rejected_requests"] += 1

            self._global_stats["rate_limit_violations"] += 1

            logger.warning(
                "Rate limit exceeded by entity %s.",
                entity_id
            )

            # Apply temporary blocking.
            if (
                state.consecutive_violations
                >= self.config.violation_threshold
            ):

                state.blocked_until = (
                    now + self.config.block_duration
                )

                state.consecutive_violations = 0

                self._global_stats["temporary_blocks"] += 1

                logger.warning(
                    "Entity %s temporarily blocked.",
                    entity_id
                )

            return False

    # ------------------------------------------------------------
    # REQUEST ENFORCEMENT
    # ------------------------------------------------------------

    def enforce(
        self,
        entity_id: str
    ) -> None:
        """
        Enforce rate limiting by raising an exception.

        Suitable for use in authentication and ticketing services.
        """

        if not self.allow_request(entity_id):

            raise RateLimitExceeded(
                f"Request rate exceeded for entity: {entity_id}"
            )

    # ------------------------------------------------------------
    # ENTITY STATUS
    # ------------------------------------------------------------

    def is_blocked(
        self,
        entity_id: str
    ) -> bool:
        """Check whether an entity is temporarily blocked."""

        self._validate_entity(entity_id)

        with self._lock:

            state = self._states.get(entity_id)

            if state is None:
                return False

            now = time.monotonic()

            if now >= state.blocked_until:
                state.blocked_until = 0.0
                return False

            return True

    # ------------------------------------------------------------
    # REMAINING TOKENS
    # ------------------------------------------------------------

    def remaining_tokens(
        self,
        entity_id: str
    ) -> float:
        """Return the entity's currently available tokens."""

        self._validate_entity(entity_id)

        now = time.monotonic()

        with self._lock:

            state = self._states.get(entity_id)

            if state is None:
                return float(self.config.capacity)

            self._refill(state, now)

            if now < state.blocked_until:
                return 0.0

            return state.tokens

    # ------------------------------------------------------------
    # ENTITY STATISTICS
    # ------------------------------------------------------------

    def get_entity_statistics(
        self,
        entity_id: str
    ) -> Dict:
        """Return request statistics for one entity."""

        self._validate_entity(entity_id)

        with self._lock:

            state = self._states.get(entity_id)

            if state is None:

                return {
                    "entity_id": entity_id,
                    "total_requests": 0,
                    "accepted_requests": 0,
                    "rejected_requests": 0,
                    "consecutive_violations": 0,
                    "blocked": False,
                    "remaining_tokens": float(
                        self.config.capacity
                    )
                }

            self._refill(
                state,
                time.monotonic()
            )

            return {
                "entity_id": entity_id,
                "total_requests": state.total_requests,
                "accepted_requests": state.accepted_requests,
                "rejected_requests": state.rejected_requests,
                "consecutive_violations":
                    state.consecutive_violations,
                "blocked": self.is_blocked(entity_id),
                "remaining_tokens": self.remaining_tokens(
                    entity_id
                )
            }

    # ------------------------------------------------------------
    # GLOBAL STATISTICS
    # ------------------------------------------------------------

    def get_global_statistics(self) -> Dict:
        """Return system-wide rate limiter statistics."""

        with self._lock:

            return {
                "total_requests":
                    self._global_stats["total_requests"],

                "accepted_requests":
                    self._global_stats["accepted_requests"],

                "rejected_requests":
                    self._global_stats["rejected_requests"],

                "rate_limit_violations":
                    self._global_stats["rate_limit_violations"],

                "temporary_blocks":
                    self._global_stats["temporary_blocks"],

                "tracked_entities": len(self._states)
            }

    # ------------------------------------------------------------
    # ADMINISTRATIVE RESET
    # ------------------------------------------------------------

    def reset_entity(
        self,
        entity_id: str
    ) -> bool:
        """
        Reset one entity's rate-limiting state.

        Intended for controlled administrative operations.
        """

        self._validate_entity(entity_id)

        with self._lock:

            if entity_id not in self._states:
                return False

            del self._states[entity_id]

            logger.info(
                "Rate limiter state reset for entity %s.",
                entity_id
            )

            return True

    def reset_all(self) -> None:
        """Reset all tracked rate-limiting state."""

        with self._lock:

            self._states.clear()

            self._global_stats.clear()

            logger.warning(
                "All rate-limiting state has been reset."
            )
