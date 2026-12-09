
"""
SAR-Sec FANET
Protocol Package

Implements the four phases of the SAR-Sec FANET protocol:

Phase 1: UAV Registration and Authentication
Phase 2: Ticket Issuance and Authorization
Phase 3: Secure Session Establishment and Communication
Phase 4: Session Termination, Renewal and Revocation
"""

# ============================================================
# PHASE 1: REGISTRATION AND AUTHENTICATION
# ============================================================

from .phase1_registration import (
    RegistrationRequest,
    RegistrationResponse,
    AuthenticationServer,
)

# ============================================================
# PHASE 2: TICKETING AND AUTHORIZATION
# ============================================================

from .phase2_ticketing import (
    TicketAuthority,
    TicketRequest,
    AuthorizationTicket,
)

# ============================================================
# PHASE 3: SECURE SESSION ESTABLISHMENT
# ============================================================

from .phase3_session import (
    SessionInitiator,
    SessionResponder,
    KeyExchange,
    SecureChannel,
    RekeyManager,
)

# ============================================================
# PHASE 4: SESSION TERMINATION AND LIFECYCLE
# ============================================================

from .phase4_termination import (
    TicketRenewalManager,
    KeyRevocationManager,
    SessionArchive,
    SessionTerminationManager,
)

# ============================================================
# PUBLIC API
# ============================================================

__all__ = [

    # Phase 1
    "RegistrationRequest",
    "RegistrationResponse",
    "AuthenticationServer",

    # Phase 2
    "TicketAuthority",
    "TicketRequest",
    "AuthorizationTicket",

    # Phase 3
    "SessionInitiator",
    "SessionResponder",
    "KeyExchange",
    "SecureChannel",
    "RekeyManager",

    # Phase 4
    "TicketRenewalManager",
    "KeyRevocationManager",
    "SessionArchive",
    "SessionTerminationManager",
]
