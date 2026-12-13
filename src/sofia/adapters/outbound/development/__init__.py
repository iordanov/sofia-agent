"""Offline development adapter; no production composition or host mutation."""
from .manifest import ABSENT
from .workspace import VirtualWorkspace
from .engine import DevelopmentEngine, OfflineValidator

__all__ = ['ABSENT', 'VirtualWorkspace', 'DevelopmentEngine', 'OfflineValidator']
