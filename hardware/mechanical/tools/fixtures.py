"""Independent cold-setting jigs and a keyed removable USB probe head.
Run with build123d from hardware/. The jigs are process studies in a plate frame
with Z=0 at the underside of the plate. J4 stays in the device STEP frame.
Printed tools are targets for cold rehearsal. Measure and shim real fixtures.
"""
from stations import setups, contacts, fences, root, jx
from frame import flat as box, disk_at as disc, join as padd, mill as pdiff, plug_pts as pads
guides = [(48.20,20.46),(48.20,28.08)]
from build123d import *
from pathlib import Path
import json, math, hashlib
from itertools import combinations
from OCP.BRepAlgoAPI import BRepAlgoAPI_Common
from OCP.GProp import GProp_GProps
from OCP.BRepGProp import BRepGProp

dest=root/'workholding'
dest.mkdir(exist_ok=True)
report={}
def item(shape,n,c):
    shape.label=n
    shape.color=Color(c)
    return shape

def collision(a,b):
    props=GProp_GProps()
    tool=BRepAlgoAPI_Common(a.wrapped,b.wrapped)
    assert tool.IsDone()
    BRepGProp.VolumeProperties_s(tool.Shape(),props)
    assert abs(props.Mass())<1e-6,(a.label,b.label,props.Mass())

def save(name,parts,cold=None,flip=False):
    for a,b in combinations(parts,2):collision(a,b)
    compound=Compound(label='P63 '+name,children=parts)
    assert compound.is_valid
    out=(root/'case' if 'J4' in name else dest)/(name+'.step')
    out.parent.mkdir(exist_ok=True)
    assert export_step(compound,out)
    check=import_step(out)
    assert check.is_valid and len(check.children)==len(parts)
    assert all(o.label and o.color for o in check.children)
    assert abs(check.volume-compound.volume)<1.e-4
    report[name]=dict(labels=[p.label for p in parts],sha256=hashlib.sha256(out.read_bytes()).hexdigest())
    if cold:
        shape=cold.rotate(Axis.Y,180) if flip else cold
        shape=shape.translate(-shape.bounding_box().min)
        assert shape.is_valid and len(shape.solids())==1
        assert export_stl(shape,dest/(name+'-cold.stl'),tolerance=.006,angular_tolerance=.12)
    print(name,len(parts),flush=True)

for name,s in setups.items():
    base=box(-4.1,-5.9,0.,53.90,54.30,2.,2.40)
    # A corner notch points to P4 pin 1 side in carrier coordinates. Left in B, right in A.
    base=pdiff(base,disc(jx(.0,s),-5.9,-.4,2.4,1.50))
    x,y=s['m']
    x=jx(x,s)
    u,v=[t/2 for t in s['span']]
    tip=2+s['riser']
    boss=box(x-u,y-v,1.95,x+u,y+v,tip,.5)
    # Fences register the left and bottom carrier edges. Opposite side has 0.14 relief.
    body=padd(base,boss,*(disc(jx(x,s),y,1.93,5.,r) for x,y,r in s['tips']),
              *(disc(jx(x,s),y,1.92,5.74,1.) for x,y in fences))
    shim=box(x-u+.18,y-v+.18,tip,x+u-.18,y+v-.18,tip+s['shim'],.4)
    assert abs(tip+s['shim']-(3.60 if s['flip'] else 5.10))<.00001
    save(name,[item(body,'01 Bench fixture - '+s['touch']+' on three tips','#427171'),
               item(shim,'02 Replace with measured 0.30 shim','#f5b050')],body)

# The mating surface is 2.60 above the copper. The pilot reaches 1.45 inside it.
blank=box(43.18,18.17,6.30,50.44,30.37,11.00,.72)
blank=padd(blank,*(disc(x,y,4.85,6.54,.90) for x,y in guides))
blank=pdiff(blank,*(disc(x,y,4.70,11.3,.65) for x,y in pads))
for mode in ('Seated','Free'):
    parts=[item(blank,'01 Insulating head - 1.30 mm potting bores','#417f83')]
    def contact(n,y,net,travel):
        # Mill-Max 0955-0-15-20-71-14-11-0. All dimensions converted from the inch drawing.
        # The gold part represents exposed plunger only. The contact cup is hollow.
        x=45.45
        h=3.70-travel
        nose=h+25.4*.061
        z1=nose+25.4*.161
        z2=z1+25.4*.007
        end=h+25.4*.362
        metal=disc(x,y,nose,z1,.035*12.7).fuse(disc(x,y,z1,z2,.042*12.7),
                disc(x,y,z2,end,.040*12.7)).cut(disc(x,y,end-25.4*.100,end+.2,.024*12.7))
        tip=h if mode=='Free' else 3.70
        r=.019*12.7
        button=fillet([e for e in disc(x,y,tip,nose,r).edges() if e.center().Z<tip+.01][0:1],.18)
        assert abs(nose-tip - (1.5494-(0 if mode=='Free' else travel)))<.00001
        parts.append(item(metal,str(n)+' '+net+' barrel and solder cup','#c69748'))
        parts.append(item(button,str(n)+' '+net+' plunger','#ffd379'))
    for c in contacts:contact(*c)
    assert .55-.10>0 and .85+.10<.050*25.4
    save('P63-J4-'+mode,parts)
report['notes']={'scope':'Nominal. Check flatness, pad finish, registration, spring force, insulation and motion on physical samples.',
   'pilot_depth_mm':1.45,'projection_mm':[round(2.60+t,3) for _,_,_,t in contacts],
   'stroke_minimum_full_mm':1.27,'assumed_set_error_mm':.1,
   'axial_block_before_reversed_ground_mm':round(1.45-.85,2),
   'radial_margin_at_0_20_offset_mm':round(.8-(.035+.002)*12.7-.20,4)}
(dest/'workholding-check.json').write_text(json.dumps(report,indent=2)+'\n')
