
"""
====================================================================
SAR-Sec FANET
Core Replay Protection Module
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Purpose:
Detect and reject replayed protocol messages.

Security mechanisms:
    - Timestamp freshness validation
    - Sequence number tracking
    - Nonce uniqueness verification
    - Duplicate message detection
    - Per-entity replay state
    - Thread-safe validation
    - Replay event statistics

Integration:
    - core/messages.py
    - core/uav_node.py
    - core/ground_control_station.py
    - protocol/phase1_registration/
    - protocol/phase2_ticketing/
    - protocol/phase3_session/

IMPORTANT:
This module validates message freshness. It does not authenticate
the sender or verify digital signatures. Those checks must be
performed by the relevant authentication and cryptographic modules.

====================================================================
"""

import logging
import threading
import time

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ================================================================
# EXCEPTIONS
# ================================================================

class ReplayProtectionError(Exception):
    """Base exception for replay protection operations."""


class ReplayDetectedError(ReplayProtectionError):
    """Raised when a replayed message is detected."""


class InvalidTimestampError(ReplayProtectionError):
    """Raised when a message timestamp is invalid or stale."""


class InvalidSequenceError(ReplayProtectionError):
    """Raised when a sequence number is invalid."""


class DuplicateNonceError(ReplayProtectionError):
    """Raised when a previously used nonce is received."""


# ================================================================
# CONFIGURATION
# ================================================================

@dataclass(frozen=True)
class ReplayProtectionConfig:
    """
    Replay protection configuration.

    timestamp_tolerance:
        Maximum permitted difference between local time and
        message creation time.

    nonce_cache_size:
        Maximum number of recent nonces retained per sender.

    sequence_window:
        Maximum accepted sequence-number gap.

    cache_expiration:
        Lifetime of cached nonce and message identifiers.
    """

    timestamp_tolerance: float = 30.0

    nonce_cache_size: int = 10000

    sequence_window: int = 100000

    cache_expiration: float = 600.0

    require_monotonic_sequence: bool = True

    def __post_init__(self):

        if self.timestamp_tolerance <= 0:
            raise ValueError(
                "Timestamp tolerance must be positive."
            )

        if self.nonce_cache_size <= 0:
            raise ValueError(
                "Nonce cache size must be positive."
            )

        if self.sequence_window <= 0:
            raise ValueError(
                "Sequence window must be positive."
            )

        if self.cache_expiration <= 0:
            raise ValueError(
                "Cache expiration must be positive."
            )


# ================================================================
# ENTITY REPLAY STATE
# ================================================================

@dataclass
class EntityReplayState:
    """Maintains replay protection information for one sender."""

    highest_sequence: int = -1

    nonces: Dict[str, float] = field(
        default_factory=dict
    )

    message_ids: Dict[str, float] = field(
        default_factory=dict
    )

    accepted_messages: int = 0

    rejected_messages: int = 0

    last_seen: float = field(
        default_factory=time.monotonic
    )


# ================================================================
# REPLAY PROTECTION ENGINE
# ================================================================

class ReplayProtection:
    """
    Thread-safe replay detection engine.

    A message is accepted only when:
        1. Its timestamp is within the configured time tolerance.
        2. Its sequence number is valid.
        3. Its nonce has not previously been used by that sender.
        4. Its message ID has not previously been processed.

    The validation operation updates replay state atomically.
    """

    def __init__(
        self,
        config: Optional[ReplayProtectionConfig] = None
    ):

        self.config = config or ReplayProtectionConfig()

        self._entities: Dict[str, EntityReplayState] = {}

        self._lock = threading.RLock()

        self._statistics = defaultdict(int)

        logger.info(
            "Replay protection initialized."
        )

    # ============================================================
    # INPUT VALIDATION
    # ============================================================

    @staticmethod
    def _validate_identity(sender_id: str) -> None:
        """Validate sender identity."""

        if (
            not isinstance(sender_id, str)
            or not sender_id.strip()
            or len(sender_id) > 128
        ):
            raise ValueError(
                "Invalid sender identity."
            )

    @staticmethod
    def _validate_timestamp(timestamp: float) -> None:
        """Validate timestamp format."""

        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
        ):
            raise InvalidTimestampError(
                "Timestamp must be numeric."
            )

        if timestamp <= 0:
            raise InvalidTimestampError(
                "Timestamp must be positive."
            )

    @staticmethod
    def _validate_sequence(sequence_number: int) -> None:
        """Validate sequence number format."""

        if (
            isinstance(sequence_number, bool)
            or not isinstance(sequence_number, int)
            or sequence_number < 0
        ):
            raise InvalidSequenceError(
                "Sequence number must be a non-negative integer."
            )

    # ============================================================
    # STATE MANAGEMENT
    # ============================================================

    def _get_entity_state(
        self,
        sender_id: str
    ) -> EntityReplayState:
        """Get or initialize replay state for a sender."""

        if sender_id not in self._entities:

            self._entities[sender_id] = EntityReplayState()

        return self._entities[sender_id]

    # ============================================================
    # TIMESTAMP VALIDATION
    # ============================================================

    def validate_timestamp(
        self,
        timestamp: float,
        current_time: Optional[float] = None
    ) -> bool:
        """
        Validate message freshness.

        Both past and excessively future timestamps are rejected.
        """

        self._validate_timestamp(timestamp)

        if current_time is None:
            current_time = time.time()

        difference = abs(
            current_time - timestamp
        )

        if difference > self.config.timestamp_tolerance:

            self._statistics["invalid_timestamps"] += 1

            raise InvalidTimestampError(
                "Message timestamp is outside the permitted window."
            )

        return True

    # ============================================================
    # CACHE EXPIRATION
    # ============================================================

    def _cleanup_expired_entries(
        self,
        state: EntityReplayState,
        now: float
    ) -> None:
        """
        Remove expired replay-cache entries.

        Expiration is based on monotonic time.
        """

        expiration = self.config.cache_expiration

        expired_nonces = [
            nonce
            for nonce, created_at in state.nonces.items()
            if now - created_at > expiration
        ]

        for nonce in expired_nonces:
            del state.nonces[nonce]

        expired_messages = [
            message_id
            for message_id, created_at in state.message_ids.items()
            if now - created_at > expiration
        ]

        for message_id in expired_messages:
            del state.message_ids[message_id]

    # ============================================================
    # NONCE VALIDATION
    # ============================================================

    def validate_nonce(
        self,
        sender_id: str,
        nonce: str,
        state: Optional[EntityReplayState] = None
    ) -> bool:
        """
        Check whether a nonce has already been received.

        When called independently, this method checks without
        reserving the nonce. Normal message processing should use
        validate_message() to validate and record atomically.
        """

        self._validate_identity(sender_id)

        if (
            not isinstance(nonce, str)
            or not nonce.strip()
            or len(nonce) > 512
        ):
            raise DuplicateNonceError(
                "Invalid message nonce."
            )

        with self._lock:

            if state is None:
                state = self._get_entity_state(sender_id)

            now = time.monotonic()

            self._cleanup_expired_entries(
                state,
                now
            )

            if nonce in state.nonces:

                self._statistics["duplicate_nonces"] += 1

                raise DuplicateNonceError(
                    "Previously used nonce detected."
                )

            return True

    # ============================================================
    # SEQUENCE NUMBER VALIDATION
    # ============================================================

    def validate_sequence(
        self,
        sender_id: str,
        sequence_number: int,
        state: Optional[EntityReplayState] = None
    ) -> bool:
        """
        Validate sender sequence progression.

        By default, sequence numbers must increase strictly.
        """

        self._validate_identity(sender_id)

        self._validate_sequence(sequence_number)

        with self._lock:

            if state is None:
                state = self._get_entity_state(sender_id)

            previous = state.highest_sequence

            if (
                self.config.require_monotonic_sequence
                and sequence_number <= previous
            ):

                self._statistics["invalid_sequences"] += 1

                raise InvalidSequenceError(
                    "Duplicate or out-of-order sequence number."
                )

            if (
                previous >= 0
                and sequence_number - previous
                > self.config.sequence_window
            ):

                self._statistics["invalid_sequences"] += 1

                raise InvalidSequenceError(
                    "Sequence number exceeds the permitted window."
                )

            return True

    # ============================================================
    # MESSAGE VALIDATION
    # ============================================================

    def validate_message(
        self,
        message,
        current_time: Optional[float] = None
    ) -> bool:
        """
        Validate and register a protocol message atomically.

        Expected message attributes:
            sender_id
            timestamp
            sequence_number
            nonce
            message_id

        Returns:
            True when the message passes replay checks.
        """

        required_attributes = (
            "sender_id",
            "timestamp",
            "sequence_number",
            "nonce",
            "message_id"
        )

        if not all(
            hasattr(message, attribute)
            for attribute in required_attributes
        ):

            raise ReplayProtectionError(
                "Invalid protocol message object."
            )

        sender_id = message.sender_id

        self._validate_identity(sender_id)

        self._validate_timestamp(message.timestamp)

        self._validate_sequence(message.sequence_number)

        if (
            not isinstance(message.nonce, str)
            or not message.nonce.strip()
            or len(message.nonce) > 512
        ):
            raise ReplayProtectionError(
                "Invalid message nonce."
            )

        if (
            not isinstance(message.message_id, str)
            or not message.message_id.strip()
            or len(message.message_id) > 128
        ):
            raise ReplayProtectionError(
                "Invalid message identifier."
            )

        now = time.monotonic()

        with self._lock:

            self._statistics["total_messages"] += 1

            state = self._get_entity_state(
                sender_id
            )

            try:

                # 1. Timestamp freshness
                self.validate_timestamp(
                    message.timestamp,
                    current_time
                )

                # 2. Remove expired cache entries
                self._cleanup_expired_entries(
                    state,
                    now
                )

                # 3. Duplicate message ID
                if message.message_id in state.message_ids:

                    self._statistics["duplicate_messages"] += 1

                    raise ReplayDetectedError(
                        "Duplicate message ID detected."
                    )

                # 4. Duplicate nonce
                if message.nonce in state.nonces:

                    self._statistics["duplicate_nonces"] += 1

                    raise DuplicateNonceError(
                        "Previously used nonce detected."
                    )

                # 5. Sequence validation
                self.validate_sequence(
                    sender_id,
                    message.sequence_number,
                    state
                )

                # 6. Register accepted message
                state.nonces[message.nonce] = now

                state.message_ids[message.message_id] = now

                state.highest_sequence = max(
                    state.highest_sequence,
                    message.sequence_number
                )

                state.accepted_messages += 1

                state.last_seen = now

                # Bound nonce and message-ID storage.
                while (
                    len(state.nonces)
                    > self.config.nonce_cache_size
                ):

                    oldest_nonce = min(
                        state.nonces,
                        key=state.nonces.get
                    )

                    del state.nonces[oldest_nonce]

                while (
                    len(state.message_ids)
                    > self.config.nonce_cache_size
                ):

                    oldest_message = min(
                        state.message_ids,
                        key=state.message_ids.get
                    )

                    del state.message_ids[oldest_message]

                self._statistics["accepted_messages"] += 1

                return True

            except ReplayProtectionError:

                state.rejected_messages += 1

                self._statistics["rejected_messages"] += 1

                logger.warning(
                    "Replay validation rejected message from %s.",
                    sender_id
                )

                raise

    # ============================================================
    # ENTITY STATISTICS
    # ============================================================

    def get_entity_statistics(
        self,
        sender_id: str
    ) -> Dict:
        """Return replay statistics for one sender."""

        self._validate_identity(sender_id)

        with self._lock:

            state = self._entities.get(sender_id)

            if state is None:

                return {
                    "sender_id": sender_id,
                    "accepted_messages": 0,
                    "rejected_messages": 0,
                    "highest_sequence": -1,
                    "cached_nonces": 0,
                    "cached_message_ids": 0
                }

            self._cleanup_expired_entries(
                state,
                time.monotonic()
            )

            return {
                "sender_id": sender_id,
                "accepted_messages": state.accepted_messages,
                "rejected_messages": state.rejected_messages,
                "highest_sequence": state.highest_sequence,
                "cached_nonces": len(state.nonces),
                "cached_message_ids": len(state.message_ids)
            }

    # ============================================================
    # GLOBAL STATISTICS
    # ============================================================

    def get_statistics(self) -> Dict:
        """Return system-wide replay protection statistics."""

        with self._lock:

            return {
                "total_messages":
                    self._statistics["total_messages"],

                "accepted_messages":
                    self._statistics["accepted_messages"],

                "rejected_messages":
                    self._statistics["rejected_messages"],

                "duplicate_messages":
                    self._statistics["duplicate_messages"],

                "duplicate_nonces":
                    self._statistics["duplicate_nonces"],

                "invalid_sequences":
                    self._statistics["invalid_sequences"],

                "invalid_timestamps":
                    self._statistics["invalid_timestamps"],

                "tracked_entities":
                    len(self._entities)
            }

    # ============================================================
    # ENTITY RESET
    # ============================================================

    def reset_entity(
        self,
        sender_id: str
    ) -> bool:
        """
        Reset replay state for an entity.

        Use only during authorized administrative operations,
        such as controlled entity re-registration.
        """

        self._validate_identity(sender_id)

        with self._lock:

            if sender_id not in self._entities:
                return False

            del self._entities[sender_id]

            logger.info(
                "Replay state reset for entity %s.",
                sender_id
            )

            return True

    def reset_all(self) -> None:
        """Reset all replay protection state and statistics."""

        with self._lock:

            self._entities.clear()

            self._statistics.clear()

            logger.warning(
                "All replay protection state has been reset."
            )


# ================================================================
# DEFAULT INSTANCE
# ================================================================

default_replay_protection = ReplayProtection()
