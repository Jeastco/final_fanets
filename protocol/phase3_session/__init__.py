
"""
SAR-Sec FANET
Protocol Phase 3: Session Establishment and Secure Communication

Modules:
    session_models
    key_exchange
    session_initiator
    session_responder
    secure_channel
    rekey

Provides the public interface for Phase 3.
"""

# ============================================================
# SESSION MODELS
# ============================================================

from .session_models import (
    SessionState,
    SessionRole,
    SessionMessageType,
    SessionParameters,
    SessionInitRequest,
    SessionInitResponse,
    SessionRecord,
)

# ============================================================
# KEY EXCHANGE
# ============================================================

from .key_exchange import (
    KeyExchange,
    KeyExchangeConfig,
    KeyExchangeResult,
    KeyExchangeError,
)

# ============================================================
# SESSION INITIATOR
# ============================================================

from .session_initiator import (
    SessionInitiator,
    SessionInitiatorConfig,
    SessionInitiatorError,
    SessionInitiatorAuthenticationError,
)

# ============================================================
# SESSION RESPONDER
# ============================================================

from .session_responder import (
    SessionResponder,
    SessionResponderConfig,
    SessionResponderError,
    SessionResponderAuthenticationError,
)

# ============================================================
# SECURE CHANNEL
# ============================================================

from .secure_channel import (
    SecureChannel,
    SecureChannelConfig,
    SecureEnvelope,
    SecureChannelError,
    SecureChannelValidationError,
    SecureChannelAuthenticationError,
    SecureChannelReplayError,
    SecureChannelStateError,
)

# ============================================================
# REKEYING
# ============================================================

from .rekey import (
    RekeyManager,
    RekeyConfig,
    RekeyRequest,
    RekeyResponse,
    RekeyResult,
    RekeyRole,
    RekeyState,
    RekeyError,
    RekeyValidationError,
    RekeyStateError,
    RekeyAuthenticationError,
    RekeyExchangeError,
)

# ============================================================
# PUBLIC API
# ============================================================

__all__ = [
    # Session models
    "SessionState",
    "SessionRole",
    "SessionMessageType",
    "SessionParameters",
    "SessionInitRequest",
    "SessionInitResponse",
    "SessionRecord",

    # Key exchange
    "KeyExchange",
    "KeyExchangeConfig",
    "KeyExchangeResult",
    "KeyExchangeError",

    # Initiator
    "SessionInitiator",
    "SessionInitiatorConfig",
    "SessionInitiatorError",
    "SessionInitiatorAuthenticationError",

    # Responder
    "SessionResponder",
    "SessionResponderConfig",
    "SessionResponderError",
    "SessionResponderAuthenticationError",

    # Secure channel
    "SecureChannel",
    "SecureChannelConfig",
    "SecureEnvelope",
    "SecureChannelError",
    "SecureChannelValidationError",
    "SecureChannelAuthenticationError",
    "SecureChannelReplayError",
    "SecureChannelStateError",

    # Rekeying
    "RekeyManager",
    "RekeyConfig",
    "RekeyRequest",
    "RekeyResponse",
    "RekeyResult",
    "RekeyRole",
    "RekeyState",
    "RekeyError",
    "RekeyValidationError",
    "RekeyStateError",
    "RekeyAuthenticationError",
    "RekeyExchangeError",
]
