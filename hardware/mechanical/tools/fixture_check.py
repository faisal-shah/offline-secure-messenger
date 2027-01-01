"""Reconstruct the carrier contact/jig constraints from release plots.
Pad geometry, position, mask and local paste are checked separately. Module outlines
and pad seats are nominal. Silkscreen and drill clearances come from the actual plots.
"""
from pathlib import Path
import json, csv, hashlib
from math import hypot
from zipfile import ZipFile
import shapely as sh
from shapely.geometry import Point,box
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'electronics/tools'))
from copper import archive, drills, gerber, combine
from stations import setups, contacts, fences, root, jx
out=root/'outputs'

def get(job,name):
    return job.read('OSM-'+name).decode()
def run():
    proof=json.loads((out/'P63-check.json').read_text())
    assert proof['board_sha256']==hashlib.sha256((root.parent/'electronics/design/OSM.kicad_pcb').read_bytes()).hexdigest()
    bounds=proof['envelopes_mm']
    idx=list(bounds).index("PCB - P63 four layers")+2
    bodies={k.split()[0]:bounds[k] for k in list(bounds)[idx:idx+141]}
    assert len(bodies)==141 and 'J4' not in bodies
    assert bodies['U4']==[1.25,-2.53,2.80,12.85,13.97,5.10],bodies['U4']
    assert abs(bodies['U1'][2]-1.80)<.001 and bodies['U1'][5]==5.10
    assert bodies['L1'][5]==5.25
    assert not proof['overlap_mm3']
    planes={r:round(5.50-v[5],4) for r,v in bodies.items()}
    assert min(planes.values())>=.20
    audit={'stack':dict(critical=[k for k,v in planes.items() if v==min(planes.values())],
                          rear_mm=sorted(planes.items(),key=lambda p:p[1])[:20]),'pads':[],'fixtures':[]}
    with ZipFile(archive) as job:
        def plot(n):return get(job,n)
        shape=gerber(plot('Edge_Cuts.gm1'),True)
        holes=[h for key in ('PTH.drl','NPTH.drl') for p,d,h in drills(plot(key))]
        metal=gerber(plot('F_Cu.gtl'))
        masked=gerber(plot('F_Mask.gts'))
        paste=gerber(plot('F_Paste.gtp'))
        # Pads are rect flashes. Test the full opening and not just its centre.
        pins={r['pin']:r for r in csv.DictReader((root.parent/'electronics/outputs/contacts.csv').open()) if r['ref']=='J4'}
        assert len(pins)==4
        for n,y,net,compression in contacts:
            f=pins[str(n)]
            assert (f['net'],float(f['X']),float(f['Y']),f['side'])==(net,45.45,y,'F')
            land=box(44.50,y-.70,46.40,y+.70)
            assert any(v.equals_exact(land,1.e-5,normalize=True) for v in metal)
            assert any(v.buffer(.001).contains(land) for v in masked)
            assert not any(land.intersects(v) for v in paste+holes)
            assert min([v.distance(land) for v in holes])>.05
            audit['pads'].append(dict(contact=n,net=net,pcb_x=45.45,pcb_y=y,case_x=47.60,case_y=round(y+4.20,2),
                                      free_projection=round(2.60+compression,4),stroke=compression))
        for x in (39.465,41.835):
            land=box(x-.49,42.17,x+.49,45.57)
            assert any(v.equals_exact(land,1e-5,normalize=True) for v in metal)
            assert not any(land.intersects(v) for v in paste+holes)
        for name,sp in setups.items():
            side=sp['touch']
            f=side=='F'
            mask=masked if f else gerber(plot('B_Mask.gbs'))
            silk=gerber(plot('F_Silkscreen.gto' if f else 'B_Silkscreen.gbo'))
            objects=[box(x,y,u,v) for key,(x,y,z,u,v,k) in bodies.items()
                     if (k>3.70 and key!='U4' if f else z<2.70)]
            obstacles=holes+mask+silk+objects+[shape.boundary]
            obstacles=[v for v in obstacles if not v.is_empty]
            tree=sh.STRtree(obstacles)
            # Compute clearance in the same rear-view coordinate system, before
            # mirroring plate A. Plane z=5.00 is the board datum in both fixtures.
            bottom={k:round(5+3.70-a[5] if f else 5+a[2]-2.70,5)
                    for k,a in bodies.items() if k!='U4' or not f}
            assert min(bottom.values())>2
            for x,y in fences:
                pt=Point(x,y)
                assert pt.distance(shape)>=.99999
                for r,v in bottom.items():
                    if v>5.74:continue
                    a,b,_,u,w,_=bodies[r]
                    assert box(a,b,u,w).distance(pt)>=1,(name,r,x,y)
            target='U1' if f else 'U4'
            x,y=sp['m']
            w,h=sp['span']
            boss=box(x-w/2,y-h/2,x+w/2,y+h/2)
            for r,v in bottom.items():
                a,b,_,u,q,_=bodies[r]
                if r==target:assert box(a,b,u,q).contains(boss)
                elif v<bottom[target]:assert not box(a,b,u,q).intersects(boss)
            # A touches the central flat of the shield. B enters the U4 opening.
            if f:assert box(22.2,6.55,42.6,22.65).contains(boss)
            else:assert not shape.intersects(boss)
            assert abs(bottom[target]-(2+sp['riser']+sp['shim']))<.00001
            audit[name]={'stop_z':bottom[target],'screened_package_boxes':len(bottom),
                         'base_clearance_mm':round(min(bottom.values())-2,4),'edge_registers':len(fences)}
            for x,y,r in sp['tips']:
                pt=Point(x,y)
                nearby=obstacles[tree.nearest(pt)]
                margin=pt.distance(nearby)-r
                print(name,x,y,'r',r,'clear',round(margin,4))
                assert margin>=.15 and shape.contains(pt),(x,y,margin)
                audit['fixtures'].append(dict(plate=name,face=side,pcb_x=x,pcb_y=y,fixture_x=round(jx(x,sp),3),fixture_y=y,
                                   contact_diameter=2*r,nearest_margin=round(margin,4)))
        rf=box(1.25,-2.53,12.85,13.97)
        corner=rf.distance(shape)
        assert .14<corner<.15
        audit['radio']=dict(outer_clearance=round(corner,4),
                            cartridge_width=11.60,antenna_to_frame=.42,corner_math=round(.6-hypot(.39,.24),4))
        # Corner radii and assembly tolerance make a coupon essential even with this relief.
        assert abs(corner-audit['radio']['corner_math'])<.0003
        assert 0.20<min(rf.bounds[0]-1.04,13.06-rf.bounds[2])<.22
    audit['scope']='Nominal only. Contact force, tolerances, solder mask buildup, wear, solder joints and signal integrity require samples.'
    for key in ('fixtures','pads'):
        rows=audit[key]
        with (out/('P63-'+key+'.csv')).open('w',encoding='utf8',newline='') as h:
            w=csv.DictWriter(h,fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    (out/'fixture-check.json').write_text(json.dumps(audit,indent=2)+'\n')
    print('OK',audit['stack']['critical'],audit['radio'])
if __name__=='__main__':run()
