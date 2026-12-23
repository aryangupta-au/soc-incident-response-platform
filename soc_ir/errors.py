"""Domain errors. The API layer maps these to HTTP status codes."""


class SocError(Exception):
    status_code = 400


class ValidationError(SocError):
    status_code = 422


class NotFoundError(SocError):
    status_code = 404


class ConflictError(SocError):
    status_code = 409


class InvalidTransitionError(ConflictError):
    """Raised when an incident status change is not in the lifecycle map."""
