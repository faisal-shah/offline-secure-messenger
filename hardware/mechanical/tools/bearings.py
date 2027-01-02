"""Physical support checks from the plotted P63 Gerbers and drill data."""
from pathlib import Path
import hashlib,json,sys,csv
from zipfile import ZipFile
import shapely as sh
from shapely.geometry import box,Point
here=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(here.parent/'analysis/tools'))
from plate import feet,seats
sys.path.insert(0,str(here.parent/'electronics/tools'))
from copper import archive,drills,gerber
reports=here/'outputs'
def rr(x,y,a,b,r):
    return box(x+r,y+r,a-r,b-r).buffer(r,quad_segs=240)
def inspect():
    source=json.loads((reports/'P63-check.json').read_text())
    e=source['envelopes_mm']
    idx=list(e).index('PCB - P63 four layers')+2
    bodies={k.split()[0]:e[k] for k in list(e)[idx:idx+145]}
    rows=[]
    with ZipFile(archive) as z:
        get=lambda n:z.read('OSM-'+n).decode()
        holes=sh.union_all([h for key in ('PTH.drl','NPTH.drl') for p,d,h in drills(get(key))])
        outline=gerber(get('Edge_Cuts.gm1'),True)
        for side in ('B','F'):
            f=side=='F'
            mask=sh.union_all(gerber(get('F_Mask.gts' if f else 'B_Mask.gbs')))
            silk=sh.union_all(gerber(get('F_Silkscreen.gto' if f else 'B_Silkscreen.gbo')))
            solids=sh.union_all([box(x,y,a,b) for x,y,zlo,a,b,zhi in bodies.values() if
                (zhi>=3.70 if f else zlo<2.70)] +[box(6.5,25.4,10.5,31),Point(8.3,22.5).buffer(4.2)]
                + [box(44.,18.50,49.77,30.04)]*f)
            for i,(x,y,r) in enumerate(seats if f else feet):
                p=Point(x,y)
                assert outline.contains(p)
                row={'side':side,'name':('ABC'[i] if f else 's'+str(i+1)),'x':x,'y':y,'radius':r}
                for item,region,g in [('edge',outline.boundary,.18),('mask_opening',mask,.2),
                        ('ink',silk,.1),('drill',holes,.1),('part',solids,.30)]:
                    dist=p.distance(region)-r
                    assert dist>=g,(side,x,y,item,dist)
                    row[item]=round(dist,4)
                rows.append(row)
    ap=rr(-1.05,-2.52,50.85,69.20,1.60)
    lens=rr(-2.05,-4.10,51.85,70.20,2.60)
    aperture=dict(name='P63',minimum_mm=round(ap.boundary.distance(lens.boundary),5),
                  area_mm2=round(lens.difference(ap).area,4),
                  continuous_015=bool(lens.buffer(-.15).covers(ap.buffer(.15))))
    assert aperture['continuous_015'] and abs(aperture['minimum_mm']-1)<.001
    report=dict(fab_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),contacts=rows,overlap=aperture)
    (reports/'bearings.json').write_text(json.dumps(report,indent=2)+'\n')
    with (reports/'bearings.csv').open('w',newline='') as s:
        w=csv.DictWriter(s,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    print('Pads checked',len(rows),'lens overlap',aperture)
if __name__=='__main__':inspect()
