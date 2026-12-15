"""Unwired guest-only test vectors. No CLI, host probe or approval path."""


def _check(value):
    if not value:
        raise RuntimeError("guest diagnostic mismatch")


def _vectors(term):
    """For future isolated, unprivileged guest children with a console."""
    import os
    import sys
    _check(os.getuid() == os.geteuid() == 65534 and sys.flags.isolated and
           sys.flags.no_site and sys.dont_write_bytecode and sys.version_info[:3] == (3, 14, 11))
    _check(term in ("linux", "vt100", "xterm", "xterm-256color", "dumb"))
    _check(os.environ.get("TERMINFO") == "/usr/lib/terminfo")
    import _curses
    import _decimal
    import _hashlib
    import _sqlite3
    import _ssl
    import ctypes
    import sysconfig
    _check(sysconfig.get_config_var("SOABI") == "cpython-314-x86_64-linux-gnu")
    _check(ctypes.sizeof(ctypes.c_void_p) == 8)
    _check(((1 << 127) - 1).bit_count() == 127)
    _check(_decimal.Decimal("1.25") * 8 == 10)
    db = _sqlite3.connect(":memory:")
    try:
        _check(db.execute("SELECT 6 * 7").fetchone() == (42,))
    finally:
        db.close()
    _check(_ssl.OPENSSL_VERSION_INFO[0] == 4)
    _check(_hashlib.openssl_sha256(b"abc").hexdigest() ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    crypto = ctypes.CDLL("/usr/lib64/libcrypto.so.4")
    available = crypto.OSSL_PROVIDER_available
    available.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
    available.restype = ctypes.c_int
    _check(available(None, b"default") == 1)
    _curses.setupterm(term, 1)
    _check(_curses.tigetstr("cr") == b"\r")


if __name__ == "__main__":
    raise SystemExit(125)
