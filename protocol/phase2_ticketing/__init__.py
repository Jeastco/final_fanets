
"""
SAR-Sec FANET
Phase 2: Ticketing Package

Provides authorization ticket models, ticket requests,
and Ticket Authority services.
"""

from .ticket_model import (
    AuthorizationTicket,
    TicketStatus,
    TicketPermission,
    TicketModelError,
    TicketModelValidationError,
    TicketModelSerializationError,
)

from .ticket_request import (
    TicketRequest,
    TicketRequestBuilder,
)

from .ticket_authority import (
    TicketAuthority,
    TicketAuthorityConfig,
)

__all__ = [
    # Ticket model
    "AuthorizationTicket",
    "TicketStatus",
    "TicketPermission",
    "TicketModelError",
    "TicketModelValidationError",
    "TicketModelSerializationError",

    # Ticket request
    "TicketRequest",
    "TicketRequestBuilder",

    # Ticket authority
    "TicketAuthority",
    "TicketAuthorityConfig",
]
