"""Wazuh Service Exceptions.

Custom exceptions for Wazuh service operations.
"""


class WazuhServiceError(Exception):
    """Base exception for all Wazuh service errors."""

    pass


class WazuhConfigurationError(WazuhServiceError):
    """Raised when there's a configuration error."""

    pass


class WazuhExpectationError(WazuhServiceError):
    """Raised when there's an error processing expectations."""

    pass


class WazuhFetchError(WazuhServiceError):
    """Raised when there's an error fetching data from Wazuh API."""

    pass


class WazuhMatchingError(WazuhServiceError):
    """Raised when there's an error matching alerts."""

    pass


class WazuhNoAlertsFoundError(WazuhServiceError):
    """Raised when no alerts are found for the search criteria."""

    pass


class WazuhNoMatchingAlertsError(WazuhServiceError):
    """Raised when alerts are found but none match the expectation."""

    pass


class WazuhDataConversionError(WazuhServiceError):
    """Raised when there's an error converting data."""

    pass


class WazuhAPIError(WazuhServiceError):
    """Raised when there's an error with Wazuh API operations."""

    pass


class WazuhNetworkError(WazuhServiceError):
    """Raised when there's a network connectivity error."""

    pass


class WazuhSessionError(WazuhServiceError):
    """Raised when there's an error with session management."""

    pass


class WazuhQueryError(WazuhServiceError):
    """Raised when there's an error with query operations."""

    pass


class WazuhValidationError(WazuhServiceError):
    """Raised when input validation fails."""

    pass


class WazuhTimeoutError(WazuhServiceError):
    """Raised when operations timeout."""

    pass


class WazuhAuthenticationError(WazuhServiceError):
    """Raised when authentication fails."""

    pass


class WazuhUngradableError(WazuhServiceError):
    """Raised when an expectation cannot be graded either way.

    Used when the expectation carries no usable signature (e.g. only unknown /
    non-canonical signature types after normalization): the collector can assert
    neither Detected nor Not Detected, so the expectation is left pending
    (omitted from the results) and re-served next cycle, rather than recorded as
    a false 'Not Detected'.
    """

    pass


# Error classes that mean "could not query/decide this cycle" (transient outage
# or ungradable), for which the expectation must be LEFT PENDING (omitted from
# results) instead of graded 'Not Detected'. Kept explicit so the batch loop can
# distinguish them from a genuine "queried successfully, nothing matched".
LEAVE_PENDING_ERRORS = (
    WazuhAPIError,
    WazuhNetworkError,
    WazuhAuthenticationError,
    WazuhTimeoutError,
    WazuhUngradableError,
)
