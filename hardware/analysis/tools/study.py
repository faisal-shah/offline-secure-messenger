"""Generate the cover, front, carrier & verification cases. Run from hardware."""
from plate import *
from itertools import product
from multiprocessing import get_context
from concurrent.futures import ProcessPoolExecutor
from time import perf_counter

names=['centre','key','module','link','cell','port']
models = {'print': ('web',.80,1700,.35)}
def jobs():
    for h in (1.6,1.02,.68):
        suffix=str(round(100*h))
        for bc in ('fixed','hinge'):
            yield dict(name='square_'+bc+suffix,h=h,bc=bc)
        for k in ([10,40,120] if h==1.02 else [40]):
            for q in range(1,4):
                yield dict(name=f'board{k}_post{q}_'+suffix,model='board',load=f'post{q}',h=h,th=1.,E=18000.,nu=.2,k=k)
        for case,(model,th,E,nu) in models.items():
            full=h==1.02
            for bc in (['hinge','fixed'] if full else ['hinge']):
                for p in (names if full else ['centre','link'])+['post1','post2','post3']:
                    yield dict(name=f'{case}_{bc}_{p}_'+suffix,model=model,load=p,h=h,th=th,E=E,nu=nu,bc=bc)
    for bc in ('hinge','fixed'):
        for label,t,E in [('pair',(.3**3*2)**(1/3),68000.),('bonded',.60,68000.)]:
            yield dict(name=f'lens_{label}_{bc}',model='front',load='touch',h=.91,th=t,E=E,nu=.23,bc=bc)
    # Registration contact load on J4 and a 1 N actuator test on the PCB.
    for nm,region in [('keypad',(18.12,9.2,1.1)),('dock',(45.45,24.27,2.10))]:
        yield dict(name='board_'+nm,model='board',load=nm,h=1.02,th=1.,E=18000,nu=.2,k=40)

def job(opt):
    loads.update(keypad=(18.12,9.2,1.1),dock=(45.45,24.27,2.10))
    f=work/opt['name']/'info.json'
    if f.exists() and f.stat().st_mtime>max(Path(__file__).stat().st_mtime,Path(__file__).with_name('plate.py').stat().st_mtime) and (f.parent/'field.npz').exists():
        return json.loads(f.read_text())
    return solve(**opt)
if __name__=='__main__':
    start=perf_counter()
    alljobs=list(jobs())
    print(len(alljobs),'cases',flush=True)
    with ProcessPoolExecutor(max_workers=2,mp_context=get_context('spawn')) as pool:
        cases=list(pool.map(job,alljobs))
    (out/'runs.json').write_text(json.dumps(cases,indent=2)+'\n')
    print(f'{len(cases)} cases saved in {perf_counter()-start:.1f} s.')
