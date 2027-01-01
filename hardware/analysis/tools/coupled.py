"""Unilateral rear support reactions by static condensation of two Elmer solves.
Each force DOF is distributed over a circular pad. Each displacement is the
work-conjugate area average. Elastic pad compression, no tensile contact.
Use constraint means for forces, interpolation only to visualise the field.
"""
from pathlib import Path
import numpy as np
from scipy.spatial import cKDTree,Delaunay
from functools import lru_cache
import json,itertools,csv
from plate import seats,feet,loads,here,work,out
from study import names

runs={j['name']:j for j in json.loads((out/'runs.json').read_text())}
@lru_cache(None)
def field(name):
    with np.load(work/name/'field.npz') as a:return {k:a[k] for k in a.files}
def table(ids):
    c=np.array([runs[i]['pads'] for i in ids]).T
    assert np.min(np.linalg.eigvalsh((c+c.T)*.5))>0
    assert np.abs(c-c.T).max()<1.e-6,c
    return c
@lru_cache(None)
def index(name):
    q=field(name)['pts']
    return Delaunay(q),cKDTree(q)
@lru_cache(None)
def project(source,target):
    # All three unit-pad meshes have the same geometry and nodes. Use
    # interpolation for the different external patch mesh.
    dst=field(target)['pts']
    src,near=index(source)
    tag=src.find_simplex(dst)
    tf=src.transform[tag]
    ab=np.einsum('nij,nj->ni',tf[:,:2],dst-tf[:,2])
    w=np.column_stack((ab,1.-ab.sum(axis=1)))
    ids=src.simplices[tag].copy()
    m=tag<0
    if m.any():
        d,i=near.query(dst[m])
        assert d.max()<.8
        w[m]=[1.,0.,0.]
        ids[m]=np.repeat(i[:,None],3,axis=1)
    return ids,w

def uniform(ids):
    one=field(ids[0])
    for i in ids[1:]:assert np.array_equal(field(i)['pts'],one['pts'])
    return np.column_stack([field(i)['w'] for i in ids])
def reactions(K,rhs,mask=7):
    # Minimisation subject to unilateral compression. There are only 8 subsets.
    for bits in range(8):
        if bits&~mask:continue
        active=[i for i in range(3) if bits&(1<<i)]
        free=[i for i in range(3) if mask&(1<<i) and i not in active]
        q=np.zeros(3)
        if active:q[active]=np.linalg.solve(K[np.ix_(active,active)],rhs[active])
        if q.min()>=-1e-8 and np.all((K@q-rhs)[free]>=-1e-8):return q
    raise ValueError('no admissible contact set')
def response(case,load,F=1.,bc='hinge',size=102,edge=40,film=40.,gap=0.,mask=7):
    tag=f'{case}_{bc}_{load}_{size}'
    ref=field(tag)
    if mask==0:
        return ref,F*ref['w'],np.zeros(3),None
    top=[f'{case}_{bc}_post{i}_{size}' for i in [1,2,3]]
    pcb=[f'board{edge}_post{i}_{size}' for i in [1,2,3]]
    Ct,Cb=table(top),table(pcb)
    K=Ct+Cb+np.eye(3)/film
    q=reactions(K,F*np.array(runs[tag]['pads'])-gap,mask)
    face=uniform(top)@q
    ids,w=project(top[0],tag)
    u=F*ref['w']-(face[ids]*w).sum(axis=1)
    board=uniform(pcb)@q
    return ref,u,q,board

# Nominal swept clearance check against the P63 component STEP envelopes.
check=json.loads((here.parent/'mechanical/outputs/P63-check.json').read_text())
boxes=check['envelopes_mm']
i0=list(boxes).index('PCB - P63 four layers')+2
intervals={}
for key,(x,y,z,a,b,c) in list(boxes.items())[i0:i0+141]:
    if c<4.15:continue
    ref=key.split()[0]
    intervals[ref]=(x,y,a,b,round(5.50-c,4))
intervals.update(J4=(44.,18.5,49.77,30.04,.30),cell=(.65,50.8,49.15,67.8,.41),
                 M1=(4.1,18.3,12.5,26.7,1.),F1=(18.9,32.1,30.9,41.1,1.10))
@lru_cache(None)
def limits(name):
    xy=field(name)['pts'];tree=cKDTree(xy)
    x,y=xy.T
    m={}
    for ref,(a,b,c,d,gap) in intervals.items():
        ii=np.where((x>=a)&(x<=c)&(y>=b)&(y<=d))[0]
        if not len(ii):ii=[tree.query([(a+c)/2,(b+d)/2])[1]]
        m[ref]=(ii,gap)
    return m

def analyze(case,load,save=False,**opts):
    tag=f"{case}_{opts.get('bc','hinge')}_{load}_{opts.get('size',102)}"
    data,w,q,board=response(case,load,**opts)
    checks=[]
    for ref,(ids,cl) in limits(tag).items():
        approach=float(w[ids].max())
        checks.append((approach/cl,ref,cl,approach))
    frac,item,gap,approach=max(checks)
    pt=w.argmax()
    ans=dict(case=case,load=load,source=tag,force_N=opts.get('F',1.),
             peak_mm=float(w[pt]),xy_mm=list(data['pts'][pt]),up_mm=float(min(0.,w.min())),
             contacts_N=q.tolist(),edge_N=float(opts.get('F',1.)-q.sum()),
             board_peak_mm=0 if board is None else float(board.max()),
             limiting=item,ratio=frac,space_mm=gap,local_mm=approach,
             deflection_ratio=float(w[pt]/runs[tag]['thickness_mm']))
    if save:
        np.savez_compressed(work/f'coupled-{case}-{load}.npz',pts=data['pts'],tri=data['tri'],w=w,
            board=board if board is not None else np.zeros(0),seats=q)
        ans['zones']={r:[round(a,6),c] for v,r,c,a in checks}
    return ans

def build():
    from itertools import chain
    batches=[]
    for opt in ('print',):
        for load in names:
            batches.append(analyze(opt,load,save=True))
    variations=[]
    for opt in ('print',):
        for load in names:
            for label,kwargs in [('hinged',{}),('bond rigid',dict(bc='fixed')),
                ('no supports',dict(mask=0)),('A only',dict(mask=1)),('B only',dict(mask=2)),
                ('C only',dict(mask=4)),('A+B',dict(mask=3)),('B+C',dict(mask=6)),('A+C',dict(mask=5)),
                ('50 um short',dict(gap=.05)),('100 um short',dict(gap=.10)),
                ('softer shelves',dict(edge=10)),('stiffer shelves',dict(edge=120)),
                ('softer feet',dict(film=10.)),('stiffer feet',dict(film=120.))]:
                trial=analyze(opt,load,**kwargs)
                trial['scenario']=label
                variations.append(trial)
    mesh=[]
    for opt in ('print',):
        for load in ('centre','link'):
            for size in (160,102,68):
                d=analyze(opt,load,size=size)
                d['step_mm']=size/100.
                mesh.append(d)
    report=dict(nominal=batches,sensitivity=variations,convergence=mesh)
    (out/'coupled.json').write_text(json.dumps(report,indent=2)+'\n')
    for filename,rows in report.items():
        csvs=[{**{k:v for k,v in d.items() if k not in ('zones','xy_mm','contacts_N')},
              'X_mm':d['xy_mm'][0],'Y_mm':d['xy_mm'][1],**{f'foot_{n}_N':v for n,v in zip('ABC',d['contacts_N'])}} for d in rows]
        with (out/(filename+'.csv')).open('w',newline='') as stream:
            w=csv.DictWriter(stream,fieldnames=list(csvs[0]))
            w.writeheader();w.writerows(csvs)
    print('Nominal 1 N results in um',flush=True)
    for item in batches:
        print(item['case'],item['load'],round(item['peak_mm']*1000),
           item['limiting'],round(item['ratio'],3),round(item['board_peak_mm']*1000))
    print('Refinement',[(i['source'],round(i['peak_mm']*1000,2)) for i in mesh])
if __name__=='__main__':build()
