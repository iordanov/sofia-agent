from sofia.adapters.outbound.development.manifest import (encode_snapshot, decode_snapshot,
    encode_patch, decode_patch, changes, canonical, unpack, ABSENT, MAX_FILE)
from sofia.application.errors import PersistenceError
from sofia.domain import Digest, RelativePath
import pytest

@pytest.mark.parametrize('files',[{}, {'src/main.asm':b''},{'src/a':bytes(range(256)),'docs/file.txt':b'hello'}])
def test_snapshot_roundtrip(files): assert decode_snapshot(encode_snapshot(files))==files

@pytest.mark.parametrize('files',[{'/etc/passwd':b'a'},{'../x':b'x'},{'src/.git/config':b'x'}, {'src/id_ed25519':b'x'},
    {'src/test.pem':b'x'}, {'src/x':b'a','src/X':b'b'}, {'src':b'x','src/y':b'y'}, {'x':b'x'*(MAX_FILE+1)},
    {'x':'not bytes'}, {str(i):b'' for i in range(257)}, {'src/x':b'a','SRC/x/y':b'b'}, {str(i):b'x'*MAX_FILE for i in range(5)}])
def test_unsafe_manifest(files):
    with pytest.raises(PersistenceError): encode_snapshot(files)

@pytest.mark.parametrize('raw',[b'{}',b'null',b'{"version":true,"files":{}}',b'{"files":{},"version":1,"version":1}',
    b'{"files": { }, "version":1}', b'{"files":{"src/a":"!"},"version":1}',b'\xff'])
def test_invalid_snapshot(raw):
    with pytest.raises(PersistenceError): decode_snapshot(raw)

def test_patch_roundtrip():
    base=Digest.of(b'a'); path=RelativePath('src/x'); raw=encode_patch(base,path,b'\0\xff')
    assert decode_patch(raw)==(base,path,b'\0\xff')
    assert ABSENT!=Digest.of(b'')

@pytest.mark.parametrize('raw',[b'{}',b'null',canonical({'base':'bad','path':'src/x','replacement':'','version':1}),
    canonical({'base':'0'*64,'path':'src/a','replacement':'!!!!','version':1})])
def test_invalid_patch(raw):
    with pytest.raises(PersistenceError): decode_patch(raw)

def test_changes():
    d=changes({'a':b'a','b':b'b','c':b'c'},{'a':b'a','b':b'B','d':b'd'})
    assert [x['path'] for x in d]==['b','c','d'] and d[1]['after'] is None and d[2]['before'] is None
