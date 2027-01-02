"""Build the P63 assembly from the routed board, fitted parts and display geometry.
Run from hardware/ after exporting build/PCBA.step. Rear coordinates in mm.
"""
from pathlib import Path
from math import sin, cos, pi, degrees
from itertools import combinations
import sys, json, hashlib, struct, gzip, base64

from build123d import *
from OCP.BRepAlgoAPI import BRepAlgoAPI_Common
from OCP.BRepGProp import BRepGProp
from OCP.GProp import GProp_GProps
from frame import *
from frame import flat as bx, disk_at as disc
from zipfile import ZIP_DEFLATED, ZipFile

here = Path(__file__).resolve().parents[1]
root = here.parent
sys.path.insert(0, str(root/'electronics/tools'))
from circuit import p
import jumper as f1

cache = root/'build'
pub = out = here/'outputs'
case = here/'case'
for folder in (cache, out, case):
    folder.mkdir(exist_ok=True)
state = dict(b=2.55, f=3.55, g=1.25, inner=5.35)
charcoal='#232d36'
sand='#e8ab50'
gold='#dfa84d'
metal='#b9c7c7'
glass=state['g']
shelf=state['inner']

def bounds(o):
    b=o.bounding_box()
    return [round(t,5) for t in (b.min.X,-b.max.Y,b.min.Z,b.max.X,-b.min.Y,b.max.Z)]
def group(name,children):
    return Compound(label=name,children=children)
def part(s,name,tint):
    a=Part(s.solids())
    a.label=name
    a.color=Color(tint)
    return a
def lead(points,radius,color,name,flat=0):
    zdir=Vector(points[1])-Vector(points[0])
    # Terminate pack wires perpendicular to the PCM face with a short
    # tangent section. A single high-curvature sweep can overrun the endpoint.
    if flat:
        t=points[-1]
        points[-1]=(t[0],t[1]+flat,t[2])
        path=Wire([Edge.make_bezier(*points),Edge.make_line(points[-1],t)])
    else:
        path=Edge.make_bezier(*points)
    tube=sweep(Plane(origin=points[0],z_dir=zdir)*Circle(radius),path=path)
    return part(tube,name,color)

# Both cable ends face the display. Keep the straight portions at the actual
# lengths in jumper.py. The half-turn angle follows the fixed web length.
X=p['J1']['x']
start=p['J1']['y']-1.
A,P=f1.tips
z1=state['f']+.05+.465
z2=glass+.50+.465
span=f1.L-A-P
theta=.8
for _ in range(12):
    theta-=(1-cos(theta)-(z1-z2)/span*theta)/(sin(theta)-(z1-z2)/span)
R=span/(2*theta)
end=start+A+2*R*sin(theta)+P
assert abs(end-41.075691)<.004 and R>3.34
def flexxyz(x,s,h):
    if s<=A:return X-x,-start-s,z1+h
    if s>=f1.L-P:return X-x,-end+f1.L-s,z2+h
    if s<=A+span/2:
        t=(s-A)/R
        return X-x,-start-A-(R+h)*sin(t),z1-R+(R+h)*cos(t)
    t=(f1.L-P-s)/R
    return X-x,-end+P+(R-h)*sin(t),z2+R-(R-h)*cos(t)
def jumper():
    cuts=[0,A,A+span/2,f1.L-P,f1.L]
    strips=[]
    for i,(a,b) in enumerate(zip(cuts,cuts[1:])):
        n=1 if i in (0,3) else 12
        strips.append(Solid.make_loft([Wire.make_polygon([flexxyz(x,a+(b-a)*j/n,h)
              for x,h in [(-6,-.053),(6,-.053),(6,.065),(-6,.065)]]) for j in range(n+1)]))
    items=[part(Part(strips),'61 F1 - 12.40 mm polyimide',sand),
           part(bx(X-6,start,z1+.065,X+6,start+A,z1+.135),'62 A stiffener','#276e8a'),
           part(bx(X-6,end-P,z2+.065,X+6,end,z2+.135),'63 P stiffener','#477d99')]
    for key,lands in f1.lands.items():
        fingers=[]
        for net,x,y,w,h in lands.values():
            xx,yy,zz=flexxyz(x,y,-.065)
            fingers.append(bx(xx-w/2,-yy-h/2,zz,xx+w/2,-yy+h/2,zz+.012))
        items.append(part(Part(fingers),('64 A' if key=='A' else '65 P')+' - 39 gold contacts',gold))
    return group('60 Custom F1-B',items)

def pcba():
    raw=import_step(cache/'PCBA.step')
    refs={(round(v['x'],4),round(-v['y'],4)):r for r,v in p.items() if v['c'] or r in ('U1','L1')}
    assert len(refs)==145
    colors={'C':'#c69c70','R':'#262b32','U':'#29313b','L':'#4d555a','Q':charcoal,
            'D':'#3e464c','J':'#f6edd2','S':'#adbcbc','Y':'#b5c5c9'}
    tint={'SW1':sand,'SW2':blue,'SW3':'#ccc8bc','U4':'#367970',
          'U1':'#98aab6','D2':'#ef7252','D3':'#ebb443'}
    items={}
    for k in raw.children:
        o=Part(k.wrapped)
        # The inner face of the FR4 is the STEP origin, beside 35 um copper.
        if k.label.endswith('_PCB') or k.label.endswith('_pad'):
            pads=k.label.endswith('_pad')
            items['1' if pads else '0']=part(o.translate((0,0,state['b']+.035)),
               'Pads - exposed lands' if pads else 'PCB - P63 four layers',gold if pads else '#155b48')
            continue
        ref=refs.pop((round(k.position.X,4),round(k.position.Y,4)))
        # U1 hangs beneath the carrier. The radio footprint already includes its recess.
        base=state['b']-.015 if ref in ('U1','U4') else state['b']+.035
        o=o.translate((0,0,base))
        if ref=='J1':
            # The stock connector model shows the spring undeflected.
            seat=bx(X-6.06,start-.055,z1-.071,X+6.06,32.80,z1+.142)
            o=Part([bit for solid in o.solids() for bit in solid.cut(seat).solids()])
        items[ref]=part(o,ref+' - '+p[ref]['value'],tint.get(ref,colors[ref[0]]))
    assert not refs and len(items)==147
    for k,z in [('U1',1.65),('U4',2.65),('L1',3.60)]:
        assert abs(bounds(items[k])[2]-z)<.002,(k,bounds(items[k]))
    assert abs(bounds(items['U1'])[5]-4.95)<.002
    assert abs(bounds(items['U4'])[5]-4.95)<.002
    assert abs(bounds(items['U4'])[1]+2.53)<.002
    assert abs(bounds(items['L1'])[5]-5.10)<.002
    return group('20 P63 PCBA - 138 factory plus 7 local',[items[k] for k in sorted(items)])

def fold(x,a):
    def point(r,t):return x,-(67.870415+r*sin(t)),glass-.32-r*cos(t)
    curves=[Edge.make_three_point_arc(point(r,0),point(r,pi/2),point(r,pi)) for r in (.33,.51)]
    curves.extend(Edge.make_line(point(.33,t),point(.51,t)) for t in (0,pi))
    return extrude(Face(Wire(curves)),amount=a-x,dir=(1,0,0))
def display():
    window=flat(.10,.020415,-.15,49.7,66.080415,.25,.65)
    tail=[(.28,44.98),(10.35,44.98),(10.35,38.36),(10.85,37.86),(40.52,37.86),
          (41,38.36),(41,52.48),(39.90,53.26),(39.90,62.07),(37.55,66.02),
          (37.55,67.870415),(12.25,67.870415),(12.25,66.02),(9.90,62.07),
          (9.1,64.02),(9.1,67.870415),(4,67.870415),(4,65.97),(.28,62.17)]
    film=extrude(Face(Wire.make_polygon([(x,-y,glass) for x,y in tail])),amount=.2,dir=(0,0,1))
    tiles=[]
    for i in range(11):
        x=14.04+i*1.95
        for j in range(2):
            if i in (7,8) and j:continue
            tiles.append(bx(x,43.620415+j*1.52,1.45,x+1.04,44.620415+j*1.52,2.45,.06))
    for i in range(4):tiles.append(bx(36.06,40.880415+i*1.60,1.45,37.48,41.73+i*1.60,2.45))
    y=41.075691-2.5
    socket=bx(18.28,y,1.75,31.52,y+3.2,2.85,.06).cut(bx(X-6.1,y-.10,z2-.10,X+6.1,end+.14,z2+.17))
    return group('10 Front window and Startek',[
        part(mill(cut_lens(),window),'11 Black mask on 0.40 cover','#182d3a'),
        part(window,'12 Touch window - 768 x 1024','#182d3a'),
        part(glass_bond(.25,.30),'13a Frame tape 0.05',beige),
        part(bx(-.53,-.689585,.25,50.33,67.72,.30,.35),'13 Optical bond - 50 um','#7aa8ab'),
        part(bx(-.755,-.819585,.30,50.555,67.870415,glass,.20),'14 Startek KD033XGOIN02','#536474'),
        part(film,'15 Factory flex and touch tail','#bc7a37'),
        part(fold(12.25,37.55),'16a Panel return','#bb6722'),
        part(fold(4.,9.1),'16b Touch return','#bb6722'),
        part(bx(10.50,50.740415,1.45,39.18,52.380415,1.78,.05),'17 Source bond',charcoal),
        part(bx(.6,45.140415,1.45,9.55,60.480415,1.84,.2),'18 Touch bridge and shield','#726653'),
        part(Part(tiles),'19 Display electronics envelopes',metal),
        part(bx(18.28,y,1.45,31.52,y+3.2,1.75,.05),'1A Socket heel',gold),
        part(socket,'1B FH26 panel socket',charcoal)])

beige='#d4aa6b'
gray='#29424c'
green='#235a62'
blue='#4a8795'
def leaf(x):
    a=Part(x.wrapped.Located(x.wrapped.Location()))
    a.label=x.label
    a.color=x.color
    return a

def over(a,b):
    bb=a.bounding_box()
    if not bb.is_inside(b.bounding_box()) and any(x<=u+.000001 or a1<=x1+.000001 for x,u,a1,x1 in zip(bb.max,b.bounding_box().min,b.bounding_box().max,bb.min)):
        return 0.
    c=BRepAlgoAPI_Common(a.wrapped,b.wrapped)
    assert c.IsDone()
    m=GProp_GProps()
    BRepGProp.VolumeProperties_s(c.Shape(),m)
    return abs(m.Mass())

def frame_group():
    tk=.80
    bond=tape_rear()
    return group('30 Frame and controls',[
        part(p_frame(),'31 Load frame 3.60',green),
        part(slider(44.65,.75),'32 Master fork',sand),
        part(slider(20.66,.75),'33 Lockdown fork',blue),
        part(disk_at(18.12,9.2,5.15,5.15+tk,1.55),'34 SW3 recessed disk',sand),
        part(disk_at(18.12,9.2,5.10,5.15,.85),'35 SW3 dot 0.05',beige),
        part(glass_bond(1.55,1.65),'36 Ledge joint 0.10',beige),
        part(bezel(),'37 Flat ledge 1.25',gray),
        part(bond,'38 Rear tape 0.10 split at sliders',beige)])

def mount():
    items=[part(disk_at(x,y,2.45,2.55,r),f'41-{i:02} PCB tape 0.10',beige)
           for i,(x,y,r) in enumerate(pad_sites,1)]
    body=disc(8.30,22.50,2.55,5.20,4.20)
    boot=bx(6.50,25.45,3.19,10.1,28.50,4.97,.12).cut(body)
    items.extend([part(body,'48 M1 - LD0825BC-0169F clearance',metal),
                  part(disc(8.30,22.50,5.20,5.35,4.2),'49 M1 adhesive 0.15','#d0b787'),
                  part(disc(8.30,22.50,2.25,2.55,4.2),'49a M1 foam 0.30','#5c606d'),
                  part(boot,'49b Lead exit envelope',charcoal)])
    for x,n,c in [(9.55,'HAP_P','#de5448'),(7.05,'HAP_N','#316eb5')]:
        items.append(lead([(x,-30.45,3.56),(x,-30.45,4.37),(x,-29.2,4.45),(x,-28.5,4.45)],
                          .17,c,'4A M1 '+n))
    return group('40 Bearings and haptics',items)

def lid():
    tk=.80
    sheets=[part(disk_at(47.88,y,5.35,5.35+tk,.55),n,tint) for y,n,tint in
            [(44.02,'52 Power window','#ef7252'),(45.74,'53 Charge window','#ebb443')]]
    for i,(x,y,r) in enumerate(post_sites,1):
        sheets.append(part(disk_at(x,y,3.55,3.65,r),f'55-{i} Compliant film 0.10',beige))
    sheets.insert(0,part(p_lid(),'51 Ribbed printed lid 0.80',gray))
    return group('50 Rear panel',sheets)

def pack():
    items=[part(bx(.65,50.80,2.25,45.65,67.80,5.25,.95),'71 Protected cell envelope',metal),
           part(bx(45.65,50.8,2.25,49.15,67.80,5.25,.55),'72 Protection and sensor envelope',sand),
           part(bx(4,52,5.25,42,66.5,shelf,.45),'73 Mounting tape 0.10','#c8afb0')]
    for j,(x,n,c) in enumerate([(39.86,'TS','#ECB94B'),(43.06,'GND',charcoal),(46.26,'BAT','#de5448')]):
        target=46.25+j*1.1
        a,b=4.90-j*.42,50.10-.43*j
        items.append(lead([(x,-48.12,3.56),(x,-48.12,a),(x,-b,a),(target,-b,a),(target,-50.80,a)],
                           .20 if j==0 else .25,c,'74 Pack '+n,flat=.16))
    for wire in items[-3:]:
        assert bounds(wire)[2] >= 3.56 and bounds(wire)[5] <= 5.10, (wire.label,bounds(wire))
    return group('70 Battery and leads',items)

def audit(model):
    rows=[]
    for g in model.children:
        for item in g.children:
            assert item.is_valid,item.label
            rows.append((g.label[:2],item,bounds(item)))
    bad=[]
    tested=0
    for (g,a,u),(h,b,v) in combinations(rows,2):
        if min(min(u[i+3],v[i+3])-max(u[i],v[i]) for i in range(3))<.0005:continue
        if g==h=='20' and any(c.label.startswith(('PCB ','Pads ')) for c in (a,b)):continue
        cut=BRepAlgoAPI_Common(a.wrapped,b.wrapped)
        assert cut.IsDone(),(a.label,b.label)
        m=GProp_GProps()
        BRepGProp.VolumeProperties_s(cut.Shape(),m)
        tested+=1
        if abs(m.Mass())>1e-5:bad.append([a.label,b.label,round(abs(m.Mass()),6)])
    return dict(revision='P63',bounds_mm=bounds(model),groups={g.label:len(g.children) for g in model.children},
        leaves=len(rows),possible_pairs=len(rows)*(len(rows)-1)//2,solid_tests=tested,
        scope='Nominal static envelopes. PCBA-to-substrate and pad contact pairs omitted. Check samples, switch travel, leads and latches separately.',
        overlap_mm3=bad, jumper=dict(length=f1.L,radius=R,degrees_per_arc=degrees(theta),z1=z1,z2=z2,
        start=start,end=end,projection=end-start),envelopes_mm={o.label:b for _,o,b in rows})

step=cache/'OSM-P63.step'
summary=out/'P63-check.json'
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def make():
    groups=[display(),pcba(),frame_group(),mount(),lid(),jumper(),pack()]
    # Bake the cover offset into the solids. OCCT can lose a surface
    # colour on import if a multi-solid leaf has a compound transform.
    def seated(item):
        moved=leaf(item)
        moved.move(Location((0,0,.15)))
        placed=Part(moved.solids())
        placed.label=item.label
        placed.color=item.color
        return placed
    model=group('OSM P63',[group(g.label,[seated(i) for i in g.children]) for g in groups])
    print('Checking assembly',bounds(model),flush=True)
    report=audit(model)
    assert report['bounds_mm']==[-2.15,-4.2,0.,51.95,70.3,6.3]
    print('Pair tests',report['solid_tests'],'intersections',report['overlap_mm3'],flush=True)
    assert not report['overlap_mm3']
    assert len(report['envelopes_mm'])==report['leaves']==200
    for k in ('z1','z2'):
        report['jumper'][k]+=.15
    assert export_step(model,step)
    report.update(sha256=digest(step),board_sha256=digest(root/'electronics/design/OSM.kicad_pcb'),
                  flex_sha256=digest(root/'electronics/flex/P63-F1.kicad_pcb'))
    summary.write_text(json.dumps(report,indent=2)+'\n')
    print('Assembly exported',flush=True)

def mesh():
    report=json.loads(summary.read_text())
    assert report['sha256']==digest(step)
    actual=import_step(step)
    assert len(actual.children)==len(report['groups'])
    keys=list(report['envelopes_mm'])
    coords=bytearray()
    records=[]
    seen=set()
    for groupname,g in zip(report['groups'],actual.children,strict=True):
        assert groupname[:2]==g.label[:2] and len(g.children)==report['groups'][groupname]
        for obj in g.children:
            name=keys[len(records)]
            ref=name.split()[0] if groupname[:2]=='20' else ('M1' if name.startswith('48 ') else '')
            assert obj.is_valid and obj.color and obj.label.startswith(name.split()[0]),(name,obj.label)
            bb=bounds(obj)
            assert max(abs(c-d) for c,d in zip(bb,report['envelopes_mm'][name]))<.025,(name,bb)
            if ref in p:seen.add(ref)
            color='#'+''.join(f'{round(t*255):02x}' for t in list(obj.color)[:3])
            vs,ts=obj.tessellate(.022,.32)
            start=len(coords)
            for v in vs:coords.extend(struct.pack('<fff',*v))
            for f in ts:coords.extend(struct.pack('<III',*f))
            info=p.get(ref,{})
            records.append(dict(g=g.label[:2],title=name,ref=ref,
                code=info.get('c','') if ref!='M1' else 'C5632412',fn=info.get('note',''),
                color=color,box=bb,off=start,n=len(vs),faces=len(ts)))
    assert seen=={r for r,v in p.items() if v['c'] or r in ('U1','M1','L1')}
    assert len(records)==report['leaves']
    report.update(valid_reimport=True,board_components=len(seen)-1,triangles=sum(r['faces'] for r in records))
    payload=dict(parts=records,b64=base64.b64encode(gzip.compress(coords,mtime=0)).decode('ascii'))
    (cache/'mesh.json').write_text(json.dumps(payload,separators=(',',':')))
    summary.write_text(json.dumps(report,indent=2)+'\n')
    with ZipFile(out/'OSM-P63-STEP.zip','w',ZIP_DEFLATED,compresslevel=6) as z:
        z.write(step,step.name)
    print('Reimported',len(records),'named parts.',flush=True)
if __name__=='__main__':
    if '--mesh-only' not in sys.argv:make()
    mesh()
