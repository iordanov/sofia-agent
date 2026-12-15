import os, time
def _mark(label):
    os.write(2, ("R6 STEP "+str(time.process_time_ns()//1000)+" "+label+"\n").encode("ascii"))
_mark("script")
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

    index = ("dumb", "vt100", "linux", "xterm", "xterm-256color").index(term)
    with open("/r5/modules", "rb") as stream:
        names = stream.read().decode("ascii").splitlines()
    _check(names == sorted(set(names)) and len(names) == 62)
    import resource
    for key, maximum in ((resource.RLIMIT_AS, 512*1024**2), (resource.RLIMIT_NPROC, 1),
                         (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_CPU, 8),
                         (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        soft, hard = resource.getrlimit(key)
        _check(0 <= soft == hard <= maximum)
    for left,right in [('_asyncio','_codecs_cn'),('_zoneinfo','_bz2')]:
        x,y=names.index(left),names.index(right)
        names[x],names[y]=names[y],names[x]
    if index==0:
        _mark('sqlite.import')
        import _sqlite3
        _mark('sqlite.connect')
        db = _sqlite3.connect(":memory:")
        try:
            _mark('sqlite.execute')
            cursor=db.execute("SELECT 6 * 7")
            _mark('sqlite.fetchone')
            _check(cursor.fetchone()==(42,))
        finally:
            _mark('sqlite.close')
            db.close()
        _mark('sqlite.done')
        os.write(2,b'R6 SQL OK\n')
    for name in names[index::5]:
        _check(name.isidentifier())
        _mark('import '+name)
        loaded = __import__(name)
        _check(loaded.__file__ == "/usr/lib/python3.14/lib-dynload/" + name +
               ".cpython-314-x86_64-linux-gnu.so")
        os.write(2, ("R6 OK %d %s\n" % (index,name)).encode("ascii"))
    if index == 1:
        _mark('provider')
        import ctypes
        _check(ctypes.sizeof(ctypes.c_void_p) == 8)
        crypto = ctypes.CDLL("/usr/lib64/libcrypto.so.4")
        available = crypto.OSSL_PROVIDER_available
        available.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
        available.restype = ctypes.c_int
        _check(available(None, b"default") == 1)
    if index == 2:
        _mark('sysconfig')
        import sysconfig
        _check(sysconfig.get_config_var("SOABI") == "cpython-314-x86_64-linux-gnu")
    if index == 3:
        _mark('openssl')
        import _ssl, _hashlib
        _check(_ssl.OPENSSL_VERSION_INFO[0] == 4)
        _check(_hashlib.openssl_sha256(b"abc").hexdigest() ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    if index == 4:
        _mark('arithmetic')
        import _decimal
        _check(((1 << int("127")) - 1).bit_count() == 127)
        _check(_decimal.Decimal("1.25") * 8 == 10)
    _mark("terminfo "+term)
    import _curses
    _curses.setupterm(term, 1)
    _check(_curses.tigetstr("cr") == b"\r")
    os.write(2,("R6 TERM "+term+"\n").encode("ascii"))

if __name__ == "__main__":
    import os
    import sys
    if __file__ != "/r5/probe.py" or os.getppid() != 1 or len(sys.argv) != 2:
        raise SystemExit(125)
    term = sys.argv[1]
    _vectors(term)
    index = ("dumb", "vt100", "linux", "xterm", "xterm-256color").index(term)
    _check(os.write(3, bytes([index])) == 1)
