"""Provider package: interface, deterministic mock, DeepSeek stub."""

from .base import MockProvider, Provider, ProviderError
from .deepseek import (
    DEFAULT_BASE_URL,
    DEEPSEEK_HOST,
    FORBIDDEN_FALLBACK_ENV,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    DeepseekHTTPError,
    DeepseekProvider,
    DeepseekResponseError,
    DeepseekTransportError,
    ProviderCallDisabled,
    ProviderConfigError,
    ProviderNotConfigured,
    resolve_model,
    resolve_role_providers,
    validate_deepseek_endpoint,
)

__all__ = [
    "Provider",
    "ProviderError",
    "MockProvider",
    "DeepseekProvider",
    "ProviderNotConfigured",
    "ProviderConfigError",
    "ProviderCallDisabled",
    "DeepseekHTTPError",
    "DeepseekTransportError",
    "DeepseekResponseError",
    "validate_deepseek_endpoint",
    "resolve_model",
    "KEY_ENV_BY_ROLE",
    "MODEL_ENV_BY_ROLE",
    "FORBIDDEN_FALLBACK_ENV",
    "DEFAULT_BASE_URL",
    "resolve_role_providers",
]
