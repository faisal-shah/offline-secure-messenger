"""Offline maps, raw export and data integrity. Run in hardware with regular Python."""
from coupled import *
import base64,struct,io,os
import matplotlib.tri as mtri
from zipfile import ZipFile,ZIP_DEFLATED
from PIL import Image, ImageDraw
from hashlib import sha256
from xml.etree import ElementTree as xml

study=json.loads((out/'coupled.json').read_text())
dim=(138,188)
xx,yy=np.meshgrid(np.linspace(-2.6,52.4,dim[0]),np.linspace(-4.35,70.45,dim[1]))
data={}
def compact(x,t,w,tag):
    # Save 0.1 um bins. No extrapolation outside the actual mesh or into holes.
    q=mtri.Triangulation(x[:,0],x[:,1],t)
    z=mtri.LinearTriInterpolator(q,w)(xx,yy)
    u=np.rint(np.ma.filled(z,0.)*10000)
    assert abs(u).max()<32767
    u[z.mask]=-32768
    d={'pixels':base64.b64encode(u.astype('<i2').tobytes()).decode(),
       'peak':float(max(w)),'top':x[np.argmax(w)].tolist(),'n':len(w),'tri':len(t)}
    return d

def vtu(name,pts,tri,w,archive):
    r=xml.Element('VTKFile',type='UnstructuredGrid',version='0.1',byte_order='LittleEndian')
    grid=xml.SubElement(r,'UnstructuredGrid')
    p=xml.SubElement(grid,'Piece',NumberOfPoints=str(len(pts)),NumberOfCells=str(len(tri)))
    def a(where,array,dtype='Float64',n=1,tag=None):
        el=xml.SubElement(where,'DataArray',type=dtype,format='binary',NumberOfComponents=str(n))
        if tag:el.set('Name',tag)
        buf=array.astype(dict(Float64='<f8',Int32='<i4',UInt8='u1')[dtype]).tobytes()
        el.text=base64.b64encode(struct.pack('<I',len(buf))+buf).decode()
    at=xml.SubElement(p,'PointData',Scalars='inward_mm',Vectors='motion_mm')
    a(at,w,tag='inward_mm')
    z=np.zeros(len(w))
    a(at,np.column_stack((z,z,w)),n=3,tag='motion_mm')
    a(xml.SubElement(p,'Points'),np.column_stack((pts,z)),n=3)
    cells=xml.SubElement(p,'Cells')
    a(cells,tri,'Int32',tag='connectivity')
    a(cells,np.arange(1,len(tri)+1)*3,'Int32',tag='offsets')
    a(cells,np.full(len(tri),5),'UInt8',tag='types')
    stream=xml.tostring(r,encoding='utf-8',xml_declaration=True)
    check=xml.fromstring(stream).find('.//PointData/DataArray')
    assert np.array_equal(np.frombuffer(base64.b64decode(check.text)[4:],'<f8'),w)
    archive.writestr(name+'.vtu',stream)
    f=io.StringIO()
    np.savetxt(f,np.column_stack((pts,w)),fmt=['%.7f','%.7f','%.10g'],delimiter=',',header='x_mm,y_mm,inward_mm',comments='')
    archive.writestr(name+'.csv',f.getvalue())

def drawmesh(case,d):
    scale=12
    im=Image.new('L',(55*scale,round(74.8*scale)),0)
    layer=ImageDraw.Draw(im)
    pts=[tuple(v) for v in ((d['pts']+[2.6,4.35])*scale).astype(int)]
    for i,j,k in d['tri']:layer.line((pts[i],pts[j],pts[k],pts[i]),210,1)
    img=Image.new('RGBA',im.size,(244,249,244,255))
    img.putalpha(im)
    img.save(work/(case+'-mesh.png'),optimize=True)

def main():
    readme="""P63 / deflection fields at 1 N

Coordinate frame is the rear PCB view. X right and Y down. All lengths are in mm.
Positive scalar inward_mm and Z vector motion_mm point inward. In ParaView use Warp
By Vector with motion_mm. A scale of 1 gives actual model displacement. Stop at
first unintended contact or outside the small displacement regime.

print-* contains the P63 lid response, *-pcb the board under the computed foot
forces, *-free the same lid with no feet engaged. The key and cell load patches
press on the lid. Lens, switch and dock fields are separate unit-load exercises.
See the analysis README for the support assumptions and limitations.
"""
    with ZipFile(out/'maps.zip','w',compression=ZIP_DEFLATED,compresslevel=5) as z:
        z.writestr('README.txt',readme)
        for row in study['nominal']:
            case,load=row['case'],row['load']
            key=case+'-'+load
            with np.load(work/f'coupled-{key}.npz') as f:
                nodes,tri,w=f['pts'],f['tri'],f['w']
                data[key]=compact(nodes,tri,w,key)
                vtu(key,nodes,tri,w,z)
                if case=='print':
                    if load=='centre':drawmesh(case,f)
                    b=field('board40_post1_102')
                    if load=='centre':drawmesh('carrier',b)
                    data[key+'-pcb']=compact(b['pts'],b['tri'],f['board'],key+'-pcb')
                    vtu(key+'-pcb',b['pts'],b['tri'],f['board'],z)
                    a=field(row['source'])
                    data[key+'-free']=compact(a['pts'],a['tri'],a['w'],key+'-free')
                    vtu(key+'-free',a['pts'],a['tri'],a['w'],z)
        for tag in ('lens_pair_hinge','lens_bonded_hinge','lens_pair_fixed','lens_bonded_fixed','board_keypad','board_dock'):
            a=field(tag)
            data[tag]=compact(a['pts'],a['tri'],a['w'],tag)
            vtu(tag,a['pts'],a['tri'],a['w'],z)
    with ZipFile(out/'maps.zip') as z:assert z.testzip() is None and len(z.namelist())==49
    (work/'maps.json').write_text(json.dumps(data,separators=(',',':')))
    with (out/'cases.csv').open('w',newline='') as s:
        q=csv.DictWriter(s,fieldnames=list(next(iter(runs.values()))))
        q.writeheader();q.writerows(runs.values())
    # Exact inputs and named physical groups for each Elmer run.
    with ZipFile(out/'inputs.zip','w',compression=ZIP_DEFLATED,compresslevel=7) as z:
        for name in runs:
            p=work/name
            for k in ['plate.msh','case.sif','plate/mesh.names']:
                z.write(p/k,name+'/'+k)
            log=(p/'solve.log').read_text(errors='ignore')
            assert 'ALL DONE' in log and not any(key in log for key in ['ERROR::','Fatal:','Illegal number'])
    print(len(data),'maps',len(runs),'raw runs')
if __name__=='__main__':main()
