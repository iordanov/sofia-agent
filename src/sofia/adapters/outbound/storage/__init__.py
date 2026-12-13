"""Persistent repository adapter; no production composition root."""
from .sqlite import SQLiteUnitOfWork
__all__=['SQLiteUnitOfWork']
