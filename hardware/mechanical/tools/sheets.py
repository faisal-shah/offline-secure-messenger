"""A4 dimensional booklet from the section drawings, print models and Elmer fields."""
from figures import *
from shots import launch,sync_playwright
import sys
sys.path.insert(0,str(here.parent/'analysis/tools'))
from plate import loads
from PIL import Image,ImageDraw
from io import BytesIO
from base64 import b64encode
import fitz
wdir=here.parent/'build/stiffness'
run=json.loads((here.parent/'analysis/results/runs.json').read_text())
fem=json.loads((here.parent/'analysis/results/coupled.json').read_text())
pages=[]
gray='#eff3ef'
def group(e,x,y,f=1):
    return f'<g transform="translate({x} {y}) scale({f})">{e}</g>'
def title(s,label):
    return [r(0,0,297,210,'white'),r(10,9,277,.7,sea),
        tx(10,15,'OSM HARDWARE     /     P63     +     MECHANICAL PROTOTYPE',2.8,sea,750),
        tx(10,25,s,6.6,ink,700),tx(287,24,label,3.1,sea,700,'end'),
        ln(10,197,287,197,slate),tx(10,202.6,'P63 assembly    •    Millimetres    /    Verify on physical samples before committing a panel or cell',2.65,slate,550),
        tx(287,202.6,f'P63      +      {len(pages)+1}   OF   5',2.8,sea,750,'end')]
def write(e):
    pages.append(svg(297,210,e))
def label(x,y,s):return tx(x,y,s,3.65,ink,750)
def note(x,y,ls,sz=3):
    return ''.join(tx(x,y+i*(sz+1.5),s,sz,ink) for i,s in enumerate(ls))
def dh(x,y,L,s):
    return ''.join([ln(x,y,x+L,y),ln(x,y-1.4,x,y+1.4),ln(x+L,y-1.4,x+L,y+1.4),circ(x,y,.33,ink),circ(x+L,y,.33,ink),tx(x+L/2,y-1.2,s,3,ink,650,'middle')])
def dv(x,y,L,s):
    return ''.join([ln(x,y,x,y+L),ln(x-1.4,y,x+1.4,y),ln(x-1.4,y+L,x+1.4,y+L),circ(x,y,.33,ink),circ(x,y+L,.33,ink),f'<g transform="translate({x-1.2} {y+L/2}) rotate(-90)">'+tx(0,0,s,3,ink,650,'middle')+'</g>'])
def table(x,y,stops,rows,inc=6.1,sz=2.92):
    items=[]
    for i,row in enumerate(rows):
        z=y+i*inc
        items.append(r(x,z-inc*.74,stops[-1],inc,sea if not i else gray if i%2 else 'white'))
        for off,t in zip(stops,row):
            items.append(tx(x+off+1.6,z,str(t),sz,'white' if i==0 else ink,700 if not i else 500))
    return ''.join(items)
def dims():
    e=title('How the window meets the frame','01    /    STACK AND BOND LINES')
    e.extend([label(10,35,'Window section    /    left edge'),
      group(section().split('>',1)[1].split('</svg>')[0],10,39,.201),
      label(117,35,'Front assembly'),
      note(117,45,[
       '1    Fit the optical adhesive to the panel.',
       '2    Center the OLED on the cover using the',
       '      mask opening and active region.',
       '3    Apply the 0.05 tape on the ledge.',
       '4    Bond the overhanging cover to the ledge.',
       '5    Use the 0.10 frame tape at the second joint.',
       '6    Check the free space behind the panel',
       '      before loading the carrier.',
       '',
       'Use a dummy until the bond is qualified.'],2.88)])
    e.extend([label(211,35,'Front view     /     1.2×'),group(''.join([
        r(0,0,54.10,74.5,'#193b46',2.70),r(.10,.10,53.90,74.30,'none',2.60,mint,.09),
        r(2.25,4.220415,49.6,66.06,'#d2e9e6',.65),
        r(2.3972,4.259615,49.3056,65.7408,'none',.1,sea,.12),
        tx(27.05,34,'768 × 1024',3,ink,700,'middle'),tx(27.05,39,'49.31 × 65.74',2.4,sea,600,'middle'),
        tx(27.05,43,'ACTIVE',1.95,sea,650,'middle')]),217,46.5,1.2),
        dh(217,43,54.1*1.2,'54.10'),dv(213,46.5,74.5*1.2,'74.50')])
    e.append(label(10,106,'Installed Z from the outside of the lens'))
    rows=[['Feature','Front Z','Rear Z','Build'],['Cover window','0.00','0.40','Clear PC'],
      ['OCA and tape','0.40','0.45','50 µm'],['OLED body','0.45','1.40','0.95 ±0.15'],
      ['Perimeter ledge','0.45','1.70','1.25'],['Ledge joint','1.70','1.80','0.10'],
      ['Load frame','1.80','5.40','3.60'],['Inner web','1.80','2.60','0.80'],
      ['B / F laminate','2.70','3.70','1.00'],['Cell and PCM','2.40','5.40','3.00 max'],
      ['Rear adhesive','5.40','5.50','0.10'],['P63 printed back','5.50','6.30','0.80']]
    e.append(table(10,114,[0,36,53,70,96],rows,6.1,2.7))
    e.extend([label(111,106,'Use the cut patterns for the edges'),
     note(111,114,['Cover 53.90 × 74.30, R2.60. Inset by 0.10.','Body corners R2.70. Lower and upper rails differ.','Inner opening 51.90 × 71.72, R1.60.','The 49.60 × 66.06 window is a mask boundary.','Leave the transparent sheet uncut there.']),
     label(111,144,'Two structural tapes'),note(111,151,[
     'Cut the perimeter ring twice. Use 0.05 at the','cover and 0.10 at the frame. Place both rings','using the aperture as the reference.',
     'The 0.70 strip has ≥0.15 lateral room each side.','Use separate rear strips to clear the paddles.','Leave the folded tail and panel back free.','Nominal clearance to the top web is 0.40.','Do a dry trial at maximum panel thickness.']),
     label(211,144,'Protect the surface'),note(211,151,['Bond the flat ledge over a smooth','reference plate. Press the perimeter','only during case closure. Verify','adhesion and optical quality on','offcuts before applying adhesive','to the actual AMOLED. The supplier','warns against localized pressure.'],2.85)])
    write(e)
def supports():
    e=title('Support points and clearances','02    /    REAR VIEW    •    1.6×')
    for j,(tag,name) in enumerate([('B','Frame under the PCB'),('F','Back seen through its skin')]):
        x=10+96*j
        e.extend([label(x,36,name),r(x,40,86.56,119.20,ink,4.35),group(plan(tag),x,40,1.6)])
    rows=[['ID','X','Y','Ø']]
    for g in d['contacts']:rows.append([g['name'].replace('s',''),f"{g['x']:.2f}",f"{g['y']:.2f}",f"{2*g['radius']:.2f}"])
    e.extend([label(201,36,'Coordinates from PCB corner'),table(201,45,[0,14,37,61,86],rows,6.50,3.00),
      note(201,134,['The PCB upper left is (0, 0). X goes right,','Y down. Add (2.15, 4.20) to measure from','the case corner in this view. Points 1–9','are on B. A, B, C are on F. Thicknesses','include no accidental print ridges.'],2.90),
      label(10,167,'Mounting layers'),note(10,174,['Apply 0.10 tape at 1–9. Use calibrated 0.10 tips','at A–C on the integral posts. Test contact','with witness film. Avoid preloading the PCB.']),
      label(106,167,'Space for the flex'),note(106,174,['P63 has a 22.5 × 6.95 × 1.95 rib and a second','14.5 × 7.58 × 0.95 step over the flex bay.','Rib bottom Z3.55, second step Z4.55.']),
      label(201,167,'Controls'),note(201,174,['Fit two sliders. Travel is 1.50. Stem width','is 1.30 in a 1.70 fork. Rear key Ø3.10 in','Ø4.30 hole, nominally recessed by 0.20.'],2.9)])
    write(e)

def templates():
    e=title('Bench registration sheet','03    /    PRINT 100% ON A4    •    1∶1')
    a=[r(0,0,54.10,74.50,'none',2.7,ink,.12),
       r(.10,.10,53.9,74.3,'none',2.60,sea,.1),
       r(2.25,4.220415,49.60,66.06,'none',.65,ink,.13),
       r(1.62,3.510415,50.86,68.409585,'none',.35,slate,.12),
       tx(27.05,35,'MASK WINDOW',2.8,ink,700,'middle'),
       tx(27.05,40,'DO NOT CUT',2.2,slate,600,'middle')]
    tape=[r(0,0,54.10,74.50,'none',2.7,ink,.12),r(1.10,1.68,51.90,71.72,'none',1.6,ink,.10),
       r(.25,.83,53.60,73.42,'none',2.45,sea,.12),
       r(.95,1.53,52.20,72.02,'none',1.75,sea,.12),
       tx(27.05,36,'0.70 TAPE',2.8,sea,700,'middle'),tx(27.05,41,'Align at opening',2.35,slate,600,'middle')]
    for j,(t,b) in enumerate([('Window and OCA',''.join(a)),('Ledge bond',''.join(tape)),('Frame · board side',plan('B',True)),('Lid · through view',plan('F',True))]):
        x=14+71*j
        e.extend([label(x,37,t),group(b,x,41)])
    e.extend([dh(14,124,50.,'50.00  •  check scale'),dv(285,48,50,'50.00  •  check scale'),
      tx(83,125,'Use the rear view. Mirror the last outline when looking directly at the inside of the back.',3.35,sea,650),
      ln(10,132,287,132),label(10,140,'USB head     /     settings from the mating face')])
    e.append(table(10,149,[0,26,48,81,110],
     [['Net','Y','Projection','Stroke'],['4  GND','20.46','3.45','0.85'],['3  D+','23.00','3.30','0.70'],
     ['2  D−','25.54','3.30','0.70'],['1  VBUS','28.08','3.15','0.55']],6.8,2.85))
    e.extend([label(129,140,'Common details'),note(129,148,[
      'X 45.45. All four holes Ø1.60.','Guide centers X 48.20, at the','outer contact Y coordinates.','Round Ø1.90 at GND. Slot 1.90','× 2.30 at VBUS. Registration','pins project 1.45. Check lead','order without power first.'],2.9),
      label(210,140,'Print check'),note(210,148,[
      'Disable fit and margins. Measure','both 50 mm scales. Use the DXFs','for cutting. The nominal alignment','guide alone cannot position thin','PSA to a 0.15 margin. Check actual','parts under magnification before','committing any adhesive.'],2.9)])
    write(e)
def pictures():
    e=title('Deflection under the same 1 N press','04    /    STATIC PLATE STUDY')
    e.extend([tx(10,34,'Calculated inward motion in µm. Numbers are peak displacement. White circles locate the external load on the back.',3.3,ink,550)])
    colors=np.array([[17,46,75],[32,101,139],[43,177,158],[180,223,137],[255,224,132],[243,147,78],[215,70,74]])
    def pic(raw,v):
        u=np.clip(v*10000*.003,0,6.)
        j=np.minimum(5,u.astype(int))
        a=np.array(colors[j]+(colors[j+1]-colors[j])*(u-j)[:,:,None],dtype=np.uint8)
        a[raw]=[13,42,49]
        io=BytesIO()
        Image.fromarray(a).save(io,'PNG')
        return 'data:image/png;base64,'+b64encode(io.getvalue()).decode()
    maps=json.loads((wdir/'maps.json').read_text())
    for i,(loc,tit) in enumerate(zip(['centre','key','module','link','cell','port'],['Center','Key surround','P4 Core','Flex bay','Cell area','USB pads'])):
        x=19+45.1*i
        e.append(tx(x+18,43,tit,3.25,ink,700,'middle'))
        for n,suffix in enumerate(['','-pcb']):
            y=47+63*n
            entry=maps['print-'+loc+suffix]
            ar=np.frombuffer(__import__('base64').b64decode(entry['pixels']),'<i2').reshape(188,138)
            url=pic(ar==-32768,ar*.0001)
            x0,y0,rad=loads[loc]
            e.append(f'<image href="{url}" x="{x}" y="{y}" width="36" height="49"/>')
            if not n:e.append(circ(x+(x0+2.6)*36/55,y+(y0+4.35)*49/74.8,rad*36/55,'none','white',.30))
            e.append(tx(x+18,y+54.9,f'{round(entry["peak"]*1000)} µm',3.45,ink,700,'middle'))
    for i,s in enumerate(['BACK','PCB']):
        e.append(f'<g transform="translate(13 {71.5+63*i}) rotate(-90)">'+tx(0,0,s,3.3,sea,750,'middle')+'</g>')
    for i,s in enumerate(['#112e4b','#20658b','#2bb19e','#b4df89','#ffe084','#f3934e','#d7464a']):e.append(r(20+13*i,174,13.2,3.8,s))
    e.extend([tx(20,182,'0',2.8,ink),tx(66,182,'100',2.8,ink,500,'middle'),tx(111,182,'200 µm',2.8,ink,500,'end'),
     note(124,176,['Common scale. A 12 mm patch bears on the material around','openings. The USB patch is 10 mm. Motion is relative to a','supported perimeter with free rotation. Lid and PCB interact','through three compression-only supports.'],2.8)])
    write(e)
def summary():
    e=title('What to measure on the bench','05    /    MODEL LIMITS AND CHECKS')
    e.append(label(10,37,'Clearance consumed in the 1 N model'))
    rows=[['Case','Patch','Peak','PCB','Part','Local','Gap','Used']]
    for j in fem['nominal']:
        rows.append(['P63',dict(centre='Center',key='Key',module='P4',link='Flex',cell='Cell',port='USB')[j['load']],
            str(round(1000*j['peak_mm'])),str(round(1000*j['board_peak_mm'])),j['limiting'],str(round(1000*j['local_mm'])),str(round(1000*j['space_mm'])),str(round(100*j['ratio']))+'%'])
    e.append(table(10,46,[0,15,36,51,65,81,98,112,130],rows,6.6,2.79))
    e.extend([label(10,95,'Pressure on the rear cover'),
        note(10,103,['Measure total load at the contact. The center is X24.90, Y33.05.',
           'At the flex, use X25.00, Y43.60. Reference the PCB corner.',
           'With 1 N over the module, the computed peak is 153 µm.',
           'The PCB flexes with the feet. Its peak can occur elsewhere.'],3)])
    e.append(note(10,135,['Peak, board motion, local motion and gap are in µm. The highest','motion may be away from the part at greatest risk. Local gap use','ignores beneficial board movement. Stop testing at first contact.'],3))
    e.extend([label(151,37,'A useful home test'),
       note(151,46,['1    Assemble the printed dummies first. Confirm fit and measure bow.',
          '2    Fit a bare or inert carrier. Use witness film at the three supports.',
          '3    Support the rim. Zero an indicator normal to the cover. Use a',
          '      soft 12 mm disk and loads of 0.25, 0.50 and 1.00 N.',
          '4    Compare readings at the same coordinates. Check return to zero.',
          '5    Stop for stickiness, interference, marking or permanent set.',
          '      Keep live cells and actual screens out of the load trial.'],2.97),
       label(151,84,'Where the model is sensitive'),
       note(151,93,['P63 center with nominal contact gives 87 µm. With the three tips',
          '0.05 mm short, it gives 122 µm. At 0.10 short it gives 160 µm.',
          'At 1 N over the flex bay, hinged and fixed rim assumptions give',
          '115 and 57 µm for P63. Edge compliance matters.',
          'The two nominal 0.30 glass layers give 122 µm in the sliding',
          'approximation and 30 µm with full composite action. Both use',
          'a hinged perimeter and a 1 N central touch.'],2.97),
       label(151,135,'Treat these results as comparisons'),
       note(151,143,['The plate model omits peel, glass fracture, cell deformation,',
          'print anisotropy, thermal distortion and drop shock. At first',
          'contact or large deflection, linear scaling loses validity.'],2.95),
       ln(10,161,287,161),label(10,170,'Solver checks'),note(10,178,[
          'Elmer Smitc plates, N and mm. All six 40 mm square checks are within 0.59% of classical plate values. Coupled medium and fine',
          'meshes differ by less than 0.2 µm for the center and cable cases. Simulated stiffness depends on assumed E, supports and gap.',
          'Open index.html for more maps and assumptions. CSVs and VTU fields are under analysis. Record measurements in mechanical/outputs/bench.csv.'],3.05)])
    write(e)
def export():
    dims();supports();templates();pictures();summary()
    body='<style>@page{size:297mm 210mm;margin:0}*{margin:0;padding:0}body>svg{display:block;width:297mm;height:210mm;break-after:page}body>svg:last-of-type{break-after:auto}</style>'+''.join(pages)
    f=wdir/'drawings.html'
    f.write_text('<!doctype html><meta charset="utf-8"><title>OSM P63 enclosure and mechanical checks</title>'+body,encoding='utf8')
    pdf=out/'Case-drawings.pdf'
    with sync_playwright() as s:
        b=launch(s);p=b.new_page(offline=True)
        p.goto(f.as_uri());p.wait_for_load_state('load')
        p.pdf(path=str(pdf),print_background=True,prefer_css_page_size=True)
        b.close()
    doc=fitz.open(pdf)
    assert len(doc)==5,len(doc)
    c=doc[2].get_drawings()
    a=[i for s in c for i in s['items'] if i[0]=='l']
    vl=[(q-p) for _,p,q in a]
    x,y=[min([v[d]*25.4/72 for v in vl if v[d]>120],key=lambda u:abs(u-50)) for d in (0,1)]
    print('50 mm bars in PDF',x,y,flush=True)
    assert abs(x-50)<.08 and abs(y-50)<.08
    for i,page in enumerate(doc):
        page.get_pixmap(matrix=fitz.Matrix(1.3,1.3)).save(wdir/'browser'/f'page{i}.png')
if __name__=='__main__':export()
