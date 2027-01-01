"""Sections, projections of printed solids and a 1:1 alignment sheet."""
from pathlib import Path
import json,struct
import numpy as np
import shapely as sh
from shapely.geometry import Polygon
here=Path(__file__).resolve().parents[1]
out=here/'outputs'
d=json.loads((out/'bearings.json').read_text())
p=json.loads((out/'fabrication.json').read_text())
ink='#13343d';sea='#237678';mint='#a0ddc6';gold='#efad4e';slate='#64798a'
def r(x,y,w,h,c,rad=0,outline='none',t=.14):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rad}" fill="{c}" stroke="{outline}" stroke-width="{t}"/>'
def ln(x,y,a,b,c=ink,t=.15):
    return f'<path d="M{x},{y} L{a},{b}" stroke="{c}" stroke-width="{t}"/>'
def tx(x,y,s,sz=3,c=ink,wt=500,an='start'):
    return f'<text x="{x}" y="{y}" font-size="{sz}" fill="{c}" font-weight="{wt}" text-anchor="{an}">{s}</text>'
def circ(x,y,rad,c=gold,st=ink,t=.12):
    return f'<circle cx="{x}" cy="{y}" r="{rad}" fill="{c}" stroke="{st}" stroke-width="{t}"/>'
def svg(w,h,elems,title=''):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" font-family="Segoe UI,Arial,sans-serif" role="img" aria-label="{title}">'+''.join(elems)+'</svg>'
def loops(shape):
    def path(loop):
        return 'M'+' '.join(f'{x:.3f},{y:.3f}' for x,y in loop.coords)+'Z'
    shape=shape.buffer(.00024,quad_segs=1).buffer(-.00024,quad_segs=1).simplify(.001)
    return ''.join(path(g.exterior)+''.join(path(h) for h in g.interiors if Polygon(h).area>.0001) for g in sh.get_parts(shape) if g.geom_type=='Polygon' and g.area>.0001)
def outline(shape,c,st='none',t=.07):
    return f'<path d="{loops(shape)}" fill-rule="evenodd" fill="{c}" stroke="{st}" stroke-width="{t}"/>'
def top(tag):
    spec=p['stl'][tag]
    dims=spec['size']
    raw=(here/spec['file']).read_bytes()
    tris=np.array([t[3:12] for t in struct.iter_unpack('<12fH',raw[84:])]).reshape(-1,3,3)
    if spec['flip']:
        tris[:,:,0]=dims[0]-tris[:,:,0];tris[:,:,2]=dims[2]-tris[:,:,2]
    tris[:,:,1]=dims[1]-tris[:,:,1]
    cols=[sea,'#5e9c97','#397378',ink,'#0d4b4a','#277d76','#263f4c','#1e5964']
    layers=[]
    for j,z in enumerate(sorted(set(tris[:,:,2].ravel().round(5)),reverse=(tag=='P63-51-Back'))):
        if tag=='P63-51-Back':
            if z>1.96:continue
        elif z<=.00001:continue
        flat=tris[(abs(tris[:,:,2]-z)<.00005).all(axis=1)]
        if not len(flat):continue
        a=sh.union_all([Polygon(t[:,:2]) for t in flat],grid_size=.0001)
        if tag=='P63-51-Back':
            color='#d2e8e5' if z>1.90 else ('#f8d491' if z>.91 else ('#81aeaf' if z>.32 else gold))
        else:color='#72b2ab' if z>3.5 else ('#37747b' if z<1.0 else '#57978e')
        layers.append(outline(a,color,ink,.06))
    return ''.join(layers)
def plan(kind,gauge=False):
    # Looking down in the rear coordinate system. The plate is X-ray transparent.
    pos=lambda x,y:(x+2.15,y+4.20)
    call=[]
    if kind in ('B','F'):
        if not gauge:call.append(top('31-Frame' if kind=='B' else 'P63-51-Back'))
        call.append(r(0,0,54.1,74.5,'none',2.7,ink,.12))
        if gauge:
            call.extend([r(1.1,1.68,51.9,71.72,'none',1.6,slate,.10),r(.10,.10,53.9,74.3,'none',2.6,sea,.10)])
        if kind=='F':
            if not gauge:
                call.append(tx(27.05,51.10,'RIB',1.84,ink,800,'middle'))
                call.append(tx(26.9,45.15,'F1',1.7,ink,800,'middle'))
            call.append(r(2.80,55,48.50,17,'none',.70,ink,.19))
            call.append(tx(27.05,64.4,'PACK  ·  48.5 × 17',2.45,ink,700,'middle'))
            if gauge:
                call.append(r(46.15,22.70,5.77,11.54,'none',.46,ink,.10))
                for x,y,a in [(45.45,k,.8) for k in (20.46,23.,25.54,28.08)]+[(18.12,9.2,2.15),(48.20,20.46,.95),(47.88,44.02,.62),(47.88,45.74,.62)]:
                    call.append(circ(*pos(x,y),a,'none',ink,.10))
                call.append(r(*pos(47.25,26.93),1.90,2.30,'none',.949,ink,.10))
        for pad in d['contacts']:
            if pad['side']!=kind:continue
            x,y=pos(pad['x'],pad['y'])
            call.append(circ(x,y,pad['radius'],gold if not gauge else 'none',ink,.11))
            if gauge:call.extend([ln(x-.5,y,x+.5,y,ink,.09),ln(x,y-.5,x,y+.5,ink,.09)])
            dx=2.6 if x<26 else -2.6
            yp=(y+2.95 if kind=='B' and pad['name']=='s9' else y+.59)
            call.append(tx(x+dx,yp,pad['name'].replace('s',''),1.76,ink if gauge or kind=='F' else 'white',800,'middle'))
    return ''.join(call)
def section():
    a=[r(0,0,500,304,'#f3f6f3',12)]
    x=57;y=66;k=117
    def block(v,w,b,c,tint):
        a.append(r(x+k*v,y+k*w,k*b,k*c,tint))
    block(0,.45,1.1,1.25,sea)
    block(0,1.80,1.1,.11,ink)
    block(.25,1.70,.70,.10,gold)
    block(.25,.4,.70,.05,gold)
    block(.10,0,3.17,.40,ink)
    block(1.62,.4,1.65,.05,'#73c9d0')
    block(1.395,.45,1.875,.95,slate)
    a.extend([tx(225,96,'0.40  COVER',15,'white',700),
              tx(249,179,'OLED · 0.95',16,'white',700),
              tx(81,208,'LEDGE',15,'white',700),
              tx(68,227,'1.25 mm',15,'white',500),
              ln(127,117,141,140,ink,.9),ln(141,140,223,140,ink,.9),tx(230,145,'0.70 tape',15,'white',700),
              tx(222,258,'0.10 joint to frame',15,ink,500),ln(147,270,211,252,ink,1)])
    left,right,label=.10,1.1,'1.00'
    v,u=x+k*left,x+k*right
    a.extend([ln(v,33,u,33,ink,1.2),ln(v,23,v,61,ink,1.1),ln(u,23,u,61,ink,1.1),
        circ(v,33,3,ink),circ(u,33,3,ink),tx(u+14,39,label+' mm overlap',17,ink,700)])
    return svg(500,304,a,'Side section at the left edge')
