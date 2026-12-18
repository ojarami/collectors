"""Wazuh Services Module.

This module provides all the service components for Wazuh integration
following the SentinelOne pattern with KISS principles.
"""

from .client_api import WazuhClientAPI
from .converter import Converter
from .exception import (
    WazuhAPIError,
    WazuhAuthenticationError,
    WazuhConfigurationError,
    WazuhDataConversionError,
    WazuhExpectationError,
    WazuhFetchError,
    WazuhMatchingError,
    WazuhNetworkError,
    WazuhNoAlertsFoundError,
    WazuhNoMatchingAlertsError,
    WazuhQueryError,
    WazuhServiceError,
    WazuhSessionError,
    WazuhTimeoutError,
    WazuhValidationError,
)
from .expectation_service import WazuhExpectationService
from .models import WazuhAlert, WazuhResponse, WazuhSearchCriteria
from .trace_service import WazuhTraceService

__all__ = [
    # Main services
    "WazuhClientAPI",
    "WazuhExpectationService",
    "WazuhTraceService",
    "Converter",
    # Models
    "WazuhAlert",
    "WazuhResponse",
    "WazuhSearchCriteria",
    # Exceptions
    "WazuhServiceError",
    "WazuhConfigurationError",
    "WazuhExpectationError",
    "WazuhFetchError",
    "WazuhMatchingError",
    "WazuhNoAlertsFoundError",
    "WazuhNoMatchingAlertsError",
    "WazuhDataConversionError",
    "WazuhAPIError",
    "WazuhNetworkError",
    "WazuhSessionError",
    "WazuhQueryError",
    "WazuhValidationError",
    "WazuhTimeoutError",
    "WazuhAuthenticationError",
]
