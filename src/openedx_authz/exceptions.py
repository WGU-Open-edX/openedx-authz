"""
Base exception types for errors raised by openedx_authz.

Callers need to tell an authz failure apart from an unrelated one without depending on how
authz stores its policy. Catch ``AuthzBackendError`` to decide whether to fail open or fail
closed when the policy store fails, and ``AuthzValidationError`` for malformed keys. The
library does not make that decision itself, because only the caller knows which is safe.

Each type also subclasses the built-in error it replaced, so existing ``except ValueError``
and ``except DatabaseError`` clauses keep catching it.

This module imports nothing else from the package so every layer, including the schema
pipeline, can depend on it.
"""

from collections.abc import Callable
from functools import wraps
from typing import ParamSpec, TypeVar

from django.db import DatabaseError

P = ParamSpec("P")
R = TypeVar("R")

__all__ = [
    "AuthzBackendError",
    "AuthzError",
    "AuthzValidationError",
]


class AuthzError(Exception):
    """Base class for every error openedx_authz raises on purpose."""


class AuthzValidationError(AuthzError, ValueError):
    """
    A key or other input is malformed, such as an unknown scope namespace or a bad glob.

    Also a ``ValueError``, which is what these errors were before this type existed.
    """


class AuthzBackendError(AuthzError, DatabaseError):
    """
    The policy store failed while serving a request.

    Raised from the original error, which stays available as ``__cause__``. Also a
    ``DatabaseError``, which is what callers had to catch before this type existed.
    """


def raise_backend_errors_as_authz_errors(func: Callable[P, R]) -> Callable[P, R]:
    """
    Re-raise a ``DatabaseError`` from ``func`` as an ``AuthzBackendError``.

    Applied to the public read functions so callers can catch an authz-owned type instead of
    the storage layer's. An ``AuthzBackendError`` raised by a nested decorated call passes
    through unchanged, so the original error is wrapped only once.
    """

    @wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except AuthzBackendError:
            raise
        except DatabaseError as exc:
            raise AuthzBackendError(f"The authz policy store failed in {func.__name__}: {exc}") from exc

    return wrapper
