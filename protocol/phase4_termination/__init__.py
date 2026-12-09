
"""
SAR-Sec FANET
Phase 4: Session Termination, Renewal and Revocation

Package exports:
    - Ticket renewal
    - Key revocation
    - Session archival
    - Session termination
"""

# ============================================================
# TICKET RENEWAL
# ============================================================

from .ticket_renewal import (
    TicketRenewalError,
    TicketRenewalValidationError,
    TicketRenewalAuthorizationError,
    TicketRenewalStateError,
    RenewalStatus,
    TicketRenewalConfig,
    TicketRenewalRecord,
    TicketRenewalManager,
)

# ============================================================
# KEY REVOCATION
# ============================================================

from .key_revocation import (
    RevocationReason,
    RevocationStatus,
    RevocationTarget,
    KeyRevocationError,
    KeyRevocationValidationError,
    KeyRevocationAuthorizationError,
    KeyRevocationOperationError,
    KeyRevocationConfig,
    RevocationRecord,
    KeyRevocationManager,
)

# ============================================================
# SESSION ARCHIVAL
# ============================================================

from .session_archive import (
    SessionArchiveError,
    SessionArchiveValidationError,
    SessionArchiveNotFoundError,
    SessionArchiveStorageError,
    ArchiveStatus,
    SessionArchiveConfig,
    SessionArchiveRecord,
    SessionArchive,
)

# ============================================================
# SESSION TERMINATION
# ============================================================

from .session_termination import (
    TerminationReason,
    TerminationStatus,
    SessionTerminationError,
    SessionTerminationValidationError,
    SessionTerminationStateError,
    SessionTerminationOperationError,
    SessionTerminationConfig,
    TerminationRecord,
    SessionTerminationManager,
)

# ============================================================
# PUBLIC API
# ============================================================

__all__ = [

    # Ticket renewal
    "TicketRenewalError",
    "TicketRenewalValidationError",
    "TicketRenewalAuthorizationError",
    "TicketRenewalStateError",
    "RenewalStatus",
    "TicketRenewalConfig",
    "TicketRenewalRecord",
    "TicketRenewalManager",

    # Key revocation
    "RevocationReason",
    "RevocationStatus",
    "RevocationTarget",
    "KeyRevocationError",
    "KeyRevocationValidationError",
    "KeyRevocationAuthorizationError",
    "KeyRevocationOperationError",
    "KeyRevocationConfig",
    "RevocationRecord",
    "KeyRevocationManager",

    # Session archival
    "SessionArchiveError",
    "SessionArchiveValidationError",
    "SessionArchiveNotFoundError",
    "SessionArchiveStorageError",
    "ArchiveStatus",
    "SessionArchiveConfig",
    "SessionArchiveRecord",
    "SessionArchive",

    # Session termination
    "TerminationReason",
    "TerminationStatus",
    "SessionTerminationError",
    "SessionTerminationValidationError",
    "SessionTerminationStateError",
    "SessionTerminationOperationError",
    "SessionTerminationConfig",
    "TerminationRecord",
    "SessionTerminationManager",
]
