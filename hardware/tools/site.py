"""Generate the offline P63 review and the kit for a print shop."""
import base64
import csv
from html import escape
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import sys

tools = Path(__file__).resolve().parent
root = tools.parent
mech = root/'mechanical'
eo = root/'electronics/outputs'
mo = mech/'outputs'
fem = root/'analysis/results'
work = root/'build/stiffness'
sys.path.insert(0, str(mech/'tools'))
from figures import section, plan, svg

def text(p):
    return p.read_text(encoding='utf-8')

def read(p):
    return json.loads(text(p))

def tab(p):
    with p.open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))

def data_uri(p):
    mime = 'webp' if p.suffix=='.webp' else 'png'
    return f'data:image/{mime};base64,'+base64.b64encode(p.read_bytes()).decode('ascii')

def kit():
    name=mo/'P63-print-and-cut.zip'
    with ZipFile(name,'w',ZIP_DEFLATED) as z:
        for folder in ['case','practice','workholding']:
            for p in sorted((mech/folder).iterdir()):
                if p.is_file(): z.write(p,p.relative_to(mech).as_posix())
        for item in ['Case-drawings.pdf','P63-board-and-fixtures.pdf','P63-pads.csv',
                     'P63-fixtures.csv','bench.csv','bearings.csv','print-check.csv','fabrication.json']:
            z.write(mo/item,'outputs/'+item)
        z.write(mech/'README.md','README.md')
    with ZipFile(name) as z:
        assert z.testzip() is None

def main():
    body=text(tools/'page.in')
    costs=tab(eo/'pair-cost.csv')
    runs=read(fem/'runs.json')
    series=read(fem/'coupled.json')
    maps=read(work/'maps.json')
    assert len(maps)==24 and len(runs)==55
    inputs=[['glass','Front module stack',1.40],['carrier','Board Z at B',2.70],
            ['board','PCB thickness',1.00],['ic','Tallest IC above F',1.60],
            ['core','Core total',3.30],['flange','Core flange',.85],
            ['radio','Radio total',2.30],['base','Radio substrate',.73],
            ['cell','Protected pack',3.00],['bow','Inward lid bow',0.],
            ['depA','Tip to pedestal A',1.70],['depB','Tip to pedestal B',.20]]
    nums=''.join(f'<label>{ttl}<input id="{n}" type="number" step=".01" min="0" max="6" value="{v:.2f}" required></label>' for n,ttl,v in inputs)
    data=dict(maps=maps,nominal=series['nominal'],sensitivity=series['sensitivity'],
              cost=costs,smts=tab(eo/'SMT/cost.csv'),parts=tab(eo/'parts.csv'),
              pins=tab(eo/'core-pins.csv'),flex=tab(eo/'F1-map.csv'),
              checks=tab(eo/'bench-log.csv'),pads=tab(mo/'P63-pads.csv'))
    assert abs(sum(float(i['pair_usd']) for i in costs)-459.7106)<.001
    photos={k:data_uri(mech/'preview'/f'P63{k}.webp') for k in
            ('front','back','inside','open','board','link','stack','profile')}
    data['photos']=photos
    data['mesh']=[data_uri(work/(p+'-mesh.png')) for p in ('print','carrier')]
    subst={'STYLE':text(tools/'page.css'),'APP':text(tools/'dashboard.js'),
           'DATA':json.dumps(data,ensure_ascii=False,separators=(',',':')).replace('<',r'\u003c'),
           'CROSS':section(),'GAUGES':nums}
    for s in ['B','F']:
        subst['PLAN_'+s]=svg(54.10,74.50,[plan(s)],'Support side '+s)
    for k,v in subst.items():
        marker='@@'+k+'@@'
        assert marker in body,k
        body=body.replace(marker,v)
    assert '@@' not in body
    (root/'index.html').write_bytes(body.encode('utf8'))
    kit()
    print('Wrote hardware/index.html and P63 print kit')

if __name__=='__main__':
    main()
