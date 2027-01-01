"""Check STL meshes and create reproducible 3MF entries."""
from collections import Counter
import hashlib, struct
from zipfile import ZipInfo, ZIP_DEFLATED
schema = 'http://schemas.microsoft.com/3dmanufacturing/core/2015/02'
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def read_stl(p, part):
    src = p.read_bytes()
    count, = struct.unpack_from('<I', src, 80)
    assert len(src) == 84 + 50*count
    index, f, edges = {}, [], Counter()
    v6 = 0.
    for t in struct.iter_unpack('<12fH', src[84:]):
        a,b,c = (index.setdefault(t[k:k+3], len(index)) for k in (3,6,9))
        assert len({a,b,c}) == 3, (p, a, b, c)
        x,y,z,i,j,k,l,m,n = t[3:12]
        v6 += x*(j*n-k*m) + y*(k*l-i*n) + z*(i*m-j*l)
        f.append((a,b,c))
        edges.update(((a,b),(b,c),(c,a)))
    assert v6>0 and abs(v6/6/part['volume_mm3']-1.) < .002
    assert all(n==1 and edges[b,a]==1 for (a,b),n in edges.items()), p
    groups = list(range(len(index)))
    def group(a):
        while groups[a] != a:
            groups[a] = groups[groups[a]]
            a = groups[a]
        return a
    for a,b in edges:
        groups[group(a)] = group(b)
    assert len(set(map(group, range(len(index))))) == 1
    for expected, axis in zip(part['size'], zip(*index)):
        assert abs(min(axis))<1e-4 and abs(max(axis)-expected)<.012, (p,min(axis),max(axis),expected)
    return list(index), f, round(v6/6,4)

def file_in_zip(z, name, body):
    h = ZipInfo(name, (2026,12,31,0,0,0))
    h.compress_type = ZIP_DEFLATED
    z.writestr(h, body)
