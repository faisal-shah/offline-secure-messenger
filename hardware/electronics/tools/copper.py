"""P63 post-plot check. Python 3.10+ and Shapely 2.1. No KiCad imports.

Accept only the subset of X2 and Excellon emitted by the P63 KiCad 10
job. Fail on unsupported drawing commands. Ignore all Gerber net names
when reconstructing electrical connections. Use the independent contact
matrix and IPC-D-356 only after physically merging the conductors.
"""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import math
from pathlib import Path
import re
from zipfile import ZipFile

import shapely as sh
from shapely import affinity
from shapely.geometry import LineString, Point, Polygon, box
from shapely.ops import polygonize

if not __debug__:
    raise SystemExit("Run with assertions enabled")
out = Path(__file__).resolve().parents[1] / "outputs"
archive = out / "OSM-P63-138-review.zip"
arc = 40                         # segments per quadrant
grid = .000001                   # 1 nm grid, mm
guard = .0005                    # tessellation comparison tolerance in mm
signature = "78ea2da1c831b912aac7b862a7a0c5b5244739715d6569e28b7c6f840d601a07"
layers = ("F_Cu.gtl","In1_Cu.g1","In2_Cu.g2","B_Cu.gbl")


origin=(100,70)
def xy(x, y, scale=1):
    # Same local coordinates as the hardware drawings.
    return round(float(x)/scale-origin[0], 6), round(-float(y)/scale-origin[1], 6)


def polygons(shape):
    if shape.is_empty:
        return
    if shape.geom_type == "Polygon":
        yield shape
    elif hasattr(shape, "geoms"):
        for group in shape.geoms:
            yield from polygons(group)


def thick(axis, radius):
    return axis.buffer(radius, quad_segs=arc)


def aperture(kind, dims):
    if kind == "C":
        (d,) = dims
        return thick(Point(0,0), d/2)
    if kind == "R":
        w,h = dims
        return box(-w/2,-h/2,w/2,h/2)
    if kind == "O":
        w,h = dims
        a,b = max(0,w-h)/2, max(0,h-w)/2
        return thick(LineString([(-a,-b),(a,b)]),min(w,h)/2)
    if kind != "RoundRect":
        raise ValueError(kind)
    radius, *corners, rotation = dims
    assert rotation == 0 and len(corners)==8
    return thick(Polygon([(x,-y) for x,y in zip(corners[::2],corners[1::2])]),radius)


def gerber(data, profile=False):
    data=data.replace('\r','')
    assert "%FSLAX46Y46*%" in data and "%MOMM*%" in data
    assert data.count("%LPD*%")==1 and data.rstrip().endswith("M02*")
    def macro(match):
        assert sha256(match[0].encode()).hexdigest()==signature, "Unsupported macro"
        return ""
    data = re.sub(r"%AM.*?\*%",macro,data,flags=re.S)
    defs, shapes = {}, []
    path = last = select = None
    clockwise = False
    for raw in data.splitlines():
        line = raw.strip()
        if not line or line.startswith(("G04", "%TF.", "%TA.", "%TO.", "%TD")):
            continue
        if line in ("%FSLAX46Y46*%","%MOMM*%","%LPD*%","G75*","M02*"):
            continue
        if (m:=re.fullmatch(r"%ADD(\d+)(\w+),([^*]+)\*%",line)):
            dims = list(map(float, m[3].split("X")))
            defs[m[1]] = (m[2],dims,aperture(m[2],dims))
            continue
        if (m:=re.fullmatch(r"D(\d+)\*",line)):
            select = defs[m[1]]
            continue
        if line in ("G01*","G02*"):
            clockwise = line=="G02*"
            assert not clockwise or profile
            continue
        if line=="G36*":
            assert path is None and not profile
            path=[]
            continue
        if line=="G37*":
            assert path and path[0]==path[-1]
            # A KiCad pour may link holes with out-and-back zero-width
            # segments. Clean those segments without convex-hulling holes.
            fill = Polygon(path)
            if not fill.is_valid:
                fill=fill.buffer(0)
            assert not fill.is_empty and fill.is_valid
            shapes.append(fill)
            path=None
            continue
        m = re.fullmatch(r"X(-?\d+)Y(-?\d+)(?:I(-?\d+)J(-?\d+))?D0([123])\*",line)
        if not m:
            raise ValueError("Unknown X2 record "+line[:100])
        q=xy(m[1],m[2],1_000_000)
        mode=int(m[5])
        if mode==2:
            if path is not None:
                assert not path
                path.append(q)
        elif mode==3:
            assert path is None and not profile
            shapes.append(affinity.translate(select[2],*q))
        elif path is not None:
            assert not clockwise
            path.append(q)
        elif clockwise:
            assert m[3] and m[4] and profile
            x0 = last[0]+float(m[3])*grid
            y0 = last[1]-float(m[4])*grid
            r=math.dist(last,(x0,y0))
            start=math.atan2(last[1]-y0,last[0]-x0)
            stop=math.atan2(q[1]-y0,q[0]-x0)
            sweep=(stop-start)%(2*math.pi)
            assert abs(math.dist(q,(x0,y0))-r)<.000005
            if abs(r-4.90)<1e-5:
                # The two motor arcs extend past 90 degrees to the exit neck.
                assert math.dist((x0,y0),(8.30,22.50))<.000005
                assert abs(sweep-math.pi+math.asin(2.28/4.90))<.00001
            else:
                assert min(abs(r-a) for a in (.7,.6,.62))<.00001 and abs(sweep-math.pi/2)<.00001
            count=math.ceil(arc*sweep/(math.pi/2))
            points=[(x0+r*math.cos(start+sweep*i/count),y0+r*math.sin(start+sweep*i/count))
                    for i in range(1,count)]
            shapes.append(LineString([last,*points,q]))
        else:
            assert select[0]=="C" and mode==1
            stroke=LineString([last,q])
            shapes.append(stroke if profile else thick(stroke,select[1][0]/2))
        last=q
    assert path is None and not clockwise and shapes
    if profile:
        regions=list(polygonize(shapes))
        part=max(regions,key=lambda s:s.area)
        assert part.is_valid and len(part.interiors)==(0 if len(layers)==2 else 2)
        assert len(regions)==1+len(part.interiors)
        assert abs(part.length-sum(g.length for g in shapes))<1e-4
        return part
    return shapes


def drills(data):
    assert "METRIC" in data and "G90" in data
    diam={}
    tool=None
    for raw in data.splitlines():
        row=raw.strip()
        if not row or row.startswith(";") or row in ("M48","M30","G90","%","FMAT,2","METRIC","G05"):
            continue
        if m:=re.fullmatch(r"T(\d+)C(\d+(?:\.\d+)?)",row):
            diam[m[1]]=float(m[2])
        elif m:=re.fullmatch(r"T(\d+)",row):
            tool=diam[m[1]]
        elif m:=re.fullmatch(r"X(-?[\d.]+)Y(-?[\d.]+)(?:G85X(-?[\d.]+)Y(-?[\d.]+))?",row):
            p=xy(m[1],m[2])
            axis=LineString([p,xy(m[3],m[4])]) if m[3] else Point(p)
            yield axis.centroid.coords[0],tool,thick(axis,tool/2)
        else:
            raise ValueError("Unknown Excellon record "+row)


def combine(shapes):
    result=sh.union_all(shapes,grid_size=grid)
    assert result.is_valid
    return result


def read_references(path, holes,pegs,flex):
    # This is deliberately separate from the polygon/through-hole graph.
    matrix = defaultdict(list)
    lands = {}
    if flex:
        from jumper import lands as l
        for k,allpins in l.items():
            for pin,(n,x,y,w,h) in allpins.items():
                r="J1" if k=="A" else "J2"
                lands[x,y]=(r+"."+str(pin),n)
                matrix[r,str(pin)].append((x,y))
    else:
        from circuit import p as components
        for row in csv.DictReader((out/"contacts.csv").open(encoding="utf8",newline="")):
            _net,x,y,ref,pin = (row[k] for k in ("net","X","Y","ref","pin"))
            pin=pin.split(":")[0]
            if pin=="hole":continue
            pt=float(x),float(y)
            if pt in lands:
                assert lands[pt]==("U3.15","GND") and ref=="U3" and pin=="15"
                continue
            assert components[ref]["pins"][pin]==_net
            lands[pt]=ref+"."+pin,_net
            matrix[ref,pin].append(pt)
    assert len(lands)==(78 if flex else 590)
    plated = {p:d for p,d,_ in holes}
    assert len(plated)==(10 if flex else 404)
    labels, nc, seen, done = {}, {}, set(), set()
    rows=path.read_text(encoding="ascii").splitlines()
    assert rows[-1].strip()=="999" and "UNITS CUST 0" in rows[2]
    unplated={q for q,d,_ in pegs}
    for record in rows[:-1]:
        if record.startswith("P  NNAME"):
            key, desc = record[8:].split()
            assert desc.startswith("unconnected-")
            nc[key]=desc
        if record.startswith("P  "):
            continue
        kind,net = record[:3],record[3:17].strip().lstrip("/")
        ref,pin = record[20:26].strip(),record[27:31].strip()
        assert kind in ("327","317","367") and record[41]=="X" and record[49]=="Y"
        point=xy(int(record[42:49])*.00254,int(record[50:57])*.00254)
        def nearest(points):
            hits=[p for p in points if math.dist(p,point)<.002]
            assert len(hits)==1, (record,hits)
            return hits[0]
        if kind=='367':
            assert ref in ('SW1','SW2') and net=='N/C'
            unplated.remove(nearest(unplated))
            continue
        if kind=="317":
            p=nearest(plated)
            assert abs(plated[p]-int(record[33:37])*.00254)<.0013
            assert p not in labels and (ref=="VIA" or (ref,pin)==("J4","SH") or ref in ('J2','J6'))
            labels[p]=net
        if ref=="VIA":
            assert kind=="317" and plated[p]<.5
            continue
        q=nearest(matrix[ref,pin])
        if kind=="317":
            assert math.dist(p,q)<.001 and plated[p]==(.50 if ref=='J4' else .65)
        if q in seen:
            assert ref=="U3" and pin=="15" and net=="GND"
            continue
        seen.add(q)
        name, signal=lands[q]
        if signal=="-":
            assert net in nc and net not in done
            assert nc[net].startswith("unconnected-("+ref+"-") and nc[net].endswith("-Pad"+pin+")")
            done.add(net)
            lands[q]=(name,"NC "+name)
        else:
            assert net==signal,(name,net,signal)
    assert len(done)==len(nc) and len(seen)==len(lands) and len(labels)==len(holes) and not unplated
    return lands, labels


def network(planes,holes,lands,barrels):
    # Merge copper by geometry alone. Every hole here is fully plated and
    # has a land on all copper films. Keeping its interior filled is therefore
    # equivalent, for connectivity, to a plated annulus on each film.
    ids = {}
    def root(key):
        ids.setdefault(key,key)
        while ids[key]!=key:
            ids[key]=ids[ids[key]]
            key=ids[key]
        return key
    indices = {n:sh.STRtree(planes[n]) for n in layers}
    def which(n,point):
        loc=indices[n].query(point,predicate="intersects")
        assert len(loc)==1,("Missing or ambiguous copper",n,point.bounds,loc)
        return n,int(loc[0])
    for p,d,drill in holes:
        parts=[which(n,drill) for n in layers]
        for piece in parts[1:]:
            ids[root(piece)]=root(parts[0])

    labels = defaultdict(set)
    names = defaultdict(list)
    vias = Counter()
    nodes = defaultdict(set)
    def label(p,net,side=0):
        group=net
        k=root(which(layers[side],Point(p)))
        labels[k].add(group)
        nodes[group].add(k)
        return group
    for p,(name,net) in lands.items():
        r=name.split('.')[0]
        side=-1 if len(layers)>2 and r in ('U1','J2','J6','R70','R74') else 0
        names[label(p,net,side)].append(name)
    for p,d,drill in holes:
        group=label(p,barrels[p])
        if d<.5:
            vias[group]+=1
    shorts=[sorted(g) for g in labels.values() if len(g)!=1]
    if shorts:
        raise ValueError("Short "+str(shorts))
    opens=[n for n,s in nodes.items() if len(s)!=1]
    if opens:
        raise ValueError("Open "+str(opens))
    assert len(labels)==len(nodes)==len(names)
    assert sum(vias.values())==len([d for _,d,_ in holes if d<.5])
    nets = {}
    for n in layers:
        for i,region in enumerate(planes[n]):
            lab=labels[root((n,i))]
            assert len(lab)==1, ("Copper island", n,i,region.bounds,region.area)
            nets[n,i]=next(iter(lab))
    return nets, names, vias



def audit(flex):
    global origin,layers
    origin=(120,80) if flex else (100,70)
    layers=('F_Cu.gtl','B_Cu.gbl') if flex else ('F_Cu.gtl','In1_Cu.g1','In2_Cu.g2','B_Cu.gbl')
    src=out/('OSM-P63-F1-review.zip' if flex else 'OSM-P63-138-review.zip')
    ip=out/('F1.d356' if flex else 'OSM.d356')
    with ZipFile(src) as job:
        assert job.testzip() is None
        def get(k):return job.read(next(n for n in job.namelist() if n.endswith('-'+k))).decode('utf8')
        cut=gerber(get('Edge_Cuts.gm1'),True)
        assert tuple(round(v,4) for v in cut.bounds)==((-6,0,6,12.40) if flex else (0,0,49.8,49.8))
        if not flex:
            assert not cut.intersects(Point(8.30,22.50).buffer(4.87))
            assert not cut.intersects(box(1.05,0.01,13.05,13.65))
            assert not cut.intersects(box(13.40,40.85,38.06,49.70))
            assert not cut.intersects(box(22,6.4,42.8,22.8))
            assert not cut.intersects(box(17.2,34.6,32.6,49.85))
            assert cut.contains(box(17.8,33.6,32.,33.845))
            assert cut.contains(box(46.86,14.55,49.79,33.99))
            assert cut.contains(box(46.4,14.55,46.84,33.99))
        holes=list(drills(get('PTH.drl')))
        pegs=list(drills(get('NPTH.drl')))
        lands,labels=read_references(ip,holes,pegs,flex)
        planes={}
        gap={}
        for lay in layers:
            cu=combine(gerber(get(lay)))
            assert cut.covers(cu),lay
            gap[lay]=round(cut.boundary.distance(cu),6)
            planes[lay]=list(polygons(cu))
        nets,names,vias=network(planes,holes,lands,labels)
        apertures=gerber(get('F_Mask.gts'))
        opening=combine(apertures)
        if flex:
            assert len(apertures)==2
            assert all(opening.covers(Point(pt)) for pt in lands)
            for n in ['pib_0.07_P200.gbr','pib_0.07_A200.gbr']:
                stiff=combine(gerber(job.read(n).decode()))
                assert cut.buffer(.001).covers(stiff)
            n_paste=0
        else:
            paste=gerber(get('F_Paste.gtp'));pastes=combine(paste)
            n_paste=len(paste)
            from release import HAND,SKIP
            src_paste=gerber(Path('build/paste-original.gtp').read_text())
            mask_local=[Point(pt) for pt,(name,_) in lands.items() if name.split('.')[0] in SKIP]
            assert len(mask_local)==63
            # U1 lies on B.Cu under placed F.Cu passives. There is no bottom stencil.
            assert not any(n.endswith('-B_Paste.gbp') for n in job.namelist())
            assert not any(pastes.covers(Point(pt)) for pt,(name,_) in lands.items()
                           if name.split('.')[0] in (HAND|{'J4'})-{'U1'})
            assert all(sum(1 for x in src_paste if x.covers(pt))==1 for pt in mask_local)
            kept=[x for x in src_paste if not any(x.covers(pt) for pt in mask_local)]
            assert len(kept)==len(paste)==412 and all(a.equals(b) for a,b in zip(kept,paste))
            assert pastes.difference(opening.buffer(.002)).area<.0002
            import circuit
            for pt,(name,net) in lands.items():
                r=name.split('.')[0]
                if not circuit.p[r]['c'] and r not in ("U1","J2","J6","R70","R74"):
                    assert not pastes.intersects(Point(pt)),name
            # Check actual drill cylinders against exposed stencil apertures, including same-net vias.
            touched=[list(pt) for pt,d,h in holes if pastes.intersects(h)]
            assert not touched,touched
        print(len(lands),'lands',len(names),'nets',len(holes),'drills',gap,flush=True)
        rows=[]
        for n in sorted(names):rows.append([n,len(names[n]),vias[n],' '.join(sorted(names[n]))])
        with (out/('F1-network.csv' if flex else 'fabrication.csv')).open('w',newline='') as h:
            csv.writer(h).writerows([['Conductor','Land count','Vias','Physical contacts']]+rows)
        return dict(archive=src.name,sha256=sha256(src.read_bytes()).hexdigest(),layers=len(planes),
            area_mm2=round(cut.area,5),copper_edge_mm=gap,land_centres=len(lands),
            conductors_including_NCs=len(names),plated_holes_by_mm=dict(Counter(d for _,d,_ in holes)),
            locators=len(pegs),paste_windows=n_paste,checked_local_omissions=0 if flex else len(mask_local),shorts=0,opens=0,islands=0)
if __name__=='__main__':
    import json
    records=[audit(False),audit(True)]
    (out/'fab-report.json').write_text(json.dumps(records,indent=2)+'\n')
