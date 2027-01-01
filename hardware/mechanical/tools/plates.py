"""Make two 3MF plates, in millimetres. Verify the actual exported mesh files."""
from pathlib import Path
from xml.etree import ElementTree as xml
from itertools import combinations
from zipfile import ZipFile
import json,sys,csv
here=Path(__file__).resolve().parents[1]
from kit import read_stl,schema,file_in_zip,digest
meta=json.loads((here/'outputs/fabrication.json').read_text())
files=meta['stl']
stls={}
summary=[]
for tag,item in files.items():
    p=here/item['file']
    v,f,vol=read_stl(p,item)
    stls[tag]=(v,f)
    summary.append([item['file'],*item['size'],vol,len(v),len(f),1,'pass',digest(p)])
with (here/'outputs/print-check.csv').open('w',newline='') as s:
    csv.writer(s).writerows([['STL','X_mm','Y_mm','Z_mm','volume_mm3','nodes','triangles','connected','oriented_edges','sha256'],*summary])
def pack(dest,parts):
    root=xml.Element('model',unit='millimeter',xmlns=schema)
    res=xml.SubElement(root,'resources')
    plate=xml.SubElement(root,'build')
    corners=[]
    for i,(name,x,y) in enumerate(parts,1):
        coords,faces=stls[name]
        a,b,_=files[name]['size']
        corners.append((x,y,x+a,y+b))
        ob=xml.SubElement(res,'object',id=str(i),type='model',name=name)
        mesh=xml.SubElement(ob,'mesh')
        vs=xml.SubElement(mesh,'vertices')
        for vx,vy,vz in coords:xml.SubElement(vs,'vertex',x=str(vx),y=str(vy),z=str(vz))
        ts=xml.SubElement(mesh,'triangles')
        for p,q,r in faces:xml.SubElement(ts,'triangle',v1=str(p),v2=str(q),v3=str(r))
        xml.SubElement(plate,'item',objectid=str(i),transform=f'1 0 0 0 1 0 0 0 1 {x} {y} 0')
    for (a,b,c,d),(p,q,r,s) in combinations(corners,2):
        assert max(a-r,b-s,p-c,q-d)>3.9
    assert min(min(x) for x in corners)>=5 and max(max(x) for x in corners)<=175
    with ZipFile(here/dest,'w') as z:
        file_in_zip(z,'[Content_Types].xml',b'<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>')
        file_in_zip(z,'_rels/.rels',b'<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>')
        file_in_zip(z,'3D/3dmodel.model',xml.tostring(root,encoding='utf-8',xml_declaration=True))
    with ZipFile(here/dest) as z:
        assert z.testzip() is None
        r=xml.fromstring(z.read('3D/3dmodel.model'))
        assert len(r.findall('.//{*}item'))==len(parts)
        for ob,(name,_,_) in zip(r.findall('.//{*}object'),parts,strict=True):
            assert ob.get('name')==name and len(ob.findall('.//{*}triangle'))==len(stls[name][1])
    print(dest,len(parts),'objects',corners)

pack('practice/P63-dry.3mf',[('A-Screen',5,5),('B-Frame',64,5),('C-PCBA',123,5),('D-Inert-pack',123,62.4),('E-Ribbed-back',5,85)])
pack('case/P63-working-parts.3mf',[('31-Frame',5,5),('37-Ledge',64,5),('P63-51-Back',5,85),('32-Slider-2x',71,89),
    ('32-Slider-2x',84,89),('P63-34-Button',98,89)])
