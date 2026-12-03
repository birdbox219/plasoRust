"""Loader and feature-flag helpers for the optional PyO3 Rust accelerator."""

import os

_RUST_MODULE = None
_RUST_LOADED = False
_RUST_DISABLED = os.environ.get("PLASO_DISABLE_RUST") == "1"


def RefreshEnv():
    """Re-reads ``PLASO_DISABLE_RUST`` from the environment (used by tests)."""
    global _RUST_DISABLED
    _RUST_DISABLED = os.environ.get("PLASO_DISABLE_RUST") == "1"


def IsEnabled():
    """Determines if the Rust accelerator extension is available and enabled.

    Can be disabled at runtime by setting environment variable
    ``PLASO_DISABLE_RUST=1`` before process startup (or calling
    ``RefreshEnv()`` in tests).

    Returns:
      bool: True if ``_plaso_rust`` is loaded and enabled.
    """
    if _RUST_DISABLED:
        return False

    return GetRustModule() is not None


def GetRustModule():
    """Retrieves the compiled ``_plaso_rust`` extension module if available.

    Returns:
      module: the ``_plaso_rust`` module or None if unavailable or disabled.
    """
    global _RUST_LOADED, _RUST_MODULE

    if _RUST_DISABLED:
        return None

    if not _RUST_LOADED:
        _RUST_LOADED = True
        try:
            import _plaso_rust  # pylint: disable=import-outside-toplevel

            _RUST_MODULE = _plaso_rust
        except ImportError:
            _RUST_MODULE = None

    return _RUST_MODULE
