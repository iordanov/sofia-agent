def _check(value):
    if not value:
        raise RuntimeError("guest diagnostic mismatch")


def _vectors(term):
    """Run only under the fixed PID 1 diagnostic parent."""
    import os
    import sys
    _check(os.getuid() == os.geteuid() == 65534 and sys.flags.isolated and
           sys.flags.no_site and sys.dont_write_bytecode and sys.version_info[:3] == (3, 14, 11))
    _check(term in ("linux", "vt100", "xterm", "xterm-256color", "dumb"))
    _check(os.environ.get("TERMINFO") == "/usr/lib/terminfo")
    _check(os.getppid() == 1 and os.getgid() == os.getegid() == 65534 and not os.getgroups())
    import importlib
    from pathlib import Path
    names = Path("/r5/modules").read_text(encoding="ascii").splitlines()
    _check(len(names) == len(set(names)) == 62)
    for name in names:
        _check(name.isidentifier())
        loaded = importlib.import_module(name)
        _check(loaded.__file__ == "/usr/lib/python3.14/lib-dynload/" + name +
               ".cpython-314-x86_64-linux-gnu.so")
    import _curses
    import _decimal
    import _hashlib
    import _sqlite3
    import _ssl
    import ctypes
    import sysconfig
    _check(sysconfig.get_config_var("SOABI") == "cpython-314-x86_64-linux-gnu")
    _check(ctypes.sizeof(ctypes.c_void_p) == 8)
    import resource
    for key, maximum in ((resource.RLIMIT_AS, 512*1024**2), (resource.RLIMIT_NPROC, 1),
                         (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_CPU, 8),
                         (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        soft, hard = resource.getrlimit(key)
        _check(0 <= soft == hard <= maximum)
    _check(((1 << int("127")) - 1).bit_count() == 127)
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
    import os
    import sys
    if __file__ != "/r5/probe.py" or os.getppid() != 1 or len(sys.argv) != 2:
        raise SystemExit(125)
    term = sys.argv[1]
    _vectors(term)
    index = ("dumb", "vt100", "linux", "xterm", "xterm-256color").index(term)
    _check(os.write(3, bytes([index])) == 1)
