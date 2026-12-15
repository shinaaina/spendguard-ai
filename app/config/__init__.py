"""Configuration and secret management package for SpendGuard AI."""

from app.config.secrets import SecretManagerProvider, get_secret
from app.config.settings import SpendGuardSettings, get_settings

__all__ = [
    "SecretManagerProvider",
    "SpendGuardSettings",
    "get_secret",
    "get_settings",
]
