"""Dimensioned P63 review set. Run from hardware/ with KiCad 10, Pillow and PyMuPDF.
Uses the plotted carrier profile, P63 F1 source, and the reimported assembly.
Dimensions are in millimeters from the unrounded carrier corner unless stated.
"""
from pathlib import Path
import fitz,os,subprocess,json,sys,csv,math,io,hashlib
from PIL import Image
sys.path.insert(0,str(Path("electronics/tools").resolve()))
from jumper import segments,lands,tips,vias,L,G
O=Path("mechanical/outputs")
T=Path("build/carrier-sheets")
T.mkdir(parents=True,exist_ok=True)
K=os.environ.get('KICAD_CLI','kicad-cli')
model=json.loads((O/'P63-check.json').read_text(encoding='utf8'))
vol=model["envelopes_mm"]
def envelope(r):
    e,=[a for k,a in vol.items() if k.startswith(r+' ')]
    return e
def z(r):
    b=envelope(r)
    return (b[2],b[5])
def sha(path):
    with path.open('rb') as s:return hashlib.file_digest(s,'sha256').hexdigest()
board=Path('electronics/design/OSM.kicad_pcb')
assert sha(board)==model['board_sha256'] and sha(Path('electronics/flex/P63-F1.kicad_pcb'))==model['flex_sha256']
assert model['bounds_mm']==[-2.15,-4.2,0,51.95,70.3,6.3] and model['valid_reimport']
assert L==12.40 and model['jumper']['length']==L and tips==(3.65,3.65)
assert z('U1')==(1.80,5.10)
doc=fitz.open()
MM=72/25.4
def rgb(v):return tuple(int(v[k:k+2],16)/255 for k in (0,2,4))
D=rgb('0C3038');A=rgb('08726C');M=rgb('E1F1EC');S=rgb('476569');LITE=rgb('EEF3F2');GR=rgb('B5CACA')
RUST=rgb('AA451A');OR=rgb('F8CC87');BLUE=rgb('C4DCE5');P=(1,1,1)
def point(x,y):return fitz.Point(x*MM,y*MM)
def rect(x,y,w,h):return fitz.Rect(x*MM,y*MM,(x+w)*MM,(y+h)*MM)
def box(x,y,w,h,fill=None,stroke=None,t=.22,r=0):
    if not r:pg.draw_rect(rect(x,y,w,h),color=stroke,fill=fill,width=t*MM)
    else:pg.draw_rect(rect(x,y,w,h),color=stroke,fill=fill,width=t*MM,radius=min(r/min(w,h),.49))
def circ(x,y,r,c,edge=None,t=.2):pg.draw_circle(point(x,y),r*MM,fill=c,color=edge,width=t*MM)
def txt(x,y,s,pt=10,c=D,b=False,align='left',limit=0):
    s=str(s)
    font='hebo' if b else 'helv'
    w=fitz.get_text_length(s,fontname=font,fontsize=pt)/MM
    if limit and w>limit:pt*=limit/w;w=limit
    if align=='right':x-=w
    if align=='center':x-=w*.5
    pg.insert_text(point(x,y),s,fontname=font,fontsize=pt,color=c)
def line(x,y,r,d,c=GR,w=.2):
    pg.draw_line(point(x,y),point(r,d),color=c,width=w*MM)
def poly(pts,fill,edge=None,lw=.2):
    pg.draw_polyline([point(*q) for q in pts],fill=fill,color=edge,width=lw*MM,closePath=True)
def dim(a,b,y,t,ext=None,v=False):
    if a>b:a,b=b,a
    x,y0=(y,(a+b)/2) if v else ((a+b)/2,y)
    def ln(x,y,r,d,c=A,w=.22):line(y,x,d,r,c,w) if v else line(x,y,r,d,c,w)
    ln(a,y,b,y)
    for k in (a,b):
        if ext!=None:ln(k,ext,k,y,GR,.14)
        ln(k-1,y+1,k+1,y-1,A,.36)
    width=fitz.get_text_length(str(t),fontname='hebo',fontsize=9)/MM
    box(x-.5*width-.9,y0-2.5,width+1.8,5,P)
    txt(x,y0+1.05,t,9,A,True,'center')
def header(heading,caption,k='A3   /   mm'):
    global pg
    pg=doc.new_page(width=420*MM,height=297*MM)
    box(13,10,21,14,D,None,.1,1.2);txt(23.5,19.6,'P63',16,P,True,'center')
    txt(40,17,heading,20,D,True)
    txt(40,23,caption,10.5,S)
    txt(405,16,'OSM    /    HARDWARE      +      P63   /   REVIEW ONLY',10,A,True,'right')
    txt(405,22,k,10,S,False,'right')
    line(13,29,407,29,A,.4);line(13,279,407,279)
    txt(13,286,'OFFLINE SECURE MESSENGER     /     P63     /     NOMINAL DESIGN     /     JAN 2027',9,S,True)
    txt(405,286,'Reference geometry   |   Confirm supplier tolerances before release               '+str(len(doc)).zfill(2),9,S,False,'right')
def band(x,y,w,s):
    box(x,y,w,8,M);txt(x+3,y+5.6,s,11,A,True,limit=w-6)
def paras(x,y,w,s,pt=10.4,c=D,dy=5.8):
    for line_ in s.split('\n'):
        a=''
        for t in line_.split():
            if a and fitz.get_text_length(a+' '+t,fontname='helv',fontsize=pt)>w*MM:
                txt(x,y,a,pt,c);a=''
                y+=dy
            a+=((' ' if a else '')+t)
        txt(x,y,a,pt,c);y+=dy
    return y
def rows(x,y,w,r,ratio=.34,step=7.3,pt=10):
    for j,(a,b) in enumerate(r):
        line(x,y+1.7,x+w,y+1.7,GR,.14)
        txt(x+2,y,a,pt,S,True,limit=w*ratio-4)
        txt(x+w*ratio,y,b,pt,D,limit=w*(1-ratio)-3)
        y+=step
    return y

def carrier():
    header('Carrier and local assembly','Top face looking into the back. Origin at the virtual upper left. X right and Y down. See the native KiCad project for fabrication.','4 : 1   /   A3   /   mm')
    edge=T/'carrier.pdf'
    subprocess.run([K,'pcb','export','pdf','--mode-multipage','-l','Edge.Cuts,F.Mask','--exclude-refdes','--exclude-value','--no-property-popups','-o',str(edge),str(board)],check=True,stdout=subprocess.DEVNULL)
    x,y,k=29.,55.,4.
    with fitz.open(edge) as pages:
        assert len(pages)==2
        for i in (1,0):
            pg.show_pdf_page(rect(x-1,y-1,49.8*k+2,49.8*k+2),pages,i,clip=rect(99.75,69.75,50.30,50.30))
    def xy(a,b):return x+k*a,y+k*b
    dim(x,x+49.8*k,41,'49.80',y)
    dim(y,y+49.8*k,18,'49.80',x,True)
    dim(x+k*1.04,x+k*13.06,49,'12.02',y)
    dim(x+k*17.1,x+k*32.7,228,'15.60',y+k*33.85)
    dim(x+k*13.36,x+k*38.10,263,'24.74',y+k*49.8)
    dim(y+20.46*k,y+28.08*k,235,'7.62',x+k*45.45,True)
    for a,b,h,t in [(7.05,6,'U4  /  BLE','Pocket depth 14.33'),(32.4,14.6,'U1  /  Shield window','22.20 x 17.90   R0.60'),(8.30,22.50,'M1','Ø9.80'),(24.90,47.30,'F1   /   panel','Root Y33.85')]:
        xx,yy=xy(a,b)
        txt(xx,yy-1,h,10.5,D,True,'center');txt(xx,yy+4.5,t,9,A,False,'center')
    txt(29,274,'Edge.Cuts + F.Mask   /   Direct KiCad plot   /   Nominal 1.00 thickness   /   Four layers',10,A,True)
    band(246,37,160,'Machining stations   /   mm from carrier origin')
    rows(246,53,160,[('U4 notch','X1.04 to 13.06, Y0 to 14.33. Support 1.04 rail.'),
        ('Core window','X21.30 to 43.50, Y5.65 to 23.55'),
        ('M1 center','X8.30, Y22.50. Lead relief X6.02 to 10.58, end Y29.00'),
        ('J4 pads','X45.45, 4 at pitch 2.54. Continuous right edge.'),
        ('F1 throat','X17.10 to 32.70, root Y33.85'),
        ('F1 extension','X13.36 to 38.10, root Y40.10'),
        ('Plated vias','404 holes. Minimum drill 0.20, minimum pad 0.40.'),
        ('Alignment','4 unplated switch locating holes. Check actual bosses.'),
        ('Stencil','412 paste windows. Use matched P63 archive only.')],.26,7.3,10.2)
    band(246,119,160,'Local parts   /   rear coordinates   /   verify on a coupon')
    rows(246,135,160,[('U1 face B','X32.40 Y14.60. Seat underside at Z1.80. Top Z5.10.'),
       ('U4 face F','X7.05 Y5.72. Seat at Z2.80. Form short links.'),
       ('L1 local','X40.65 Y43.87. XGL4015-152MEC, pads at 2.37 pitch.'),
       ('Contact Y','20.46 GND   /   23.00 D+   /   25.54 D-   /   28.08 VBUS'),
       ('J1 and U5','Seat J1 at X24.90 Y30.152. RTC at X32.24 Y2.56.'),
       ('SW1 and SW2','Power X44.65 Y1.93. Lockdown X20.66 Y1.83.'),
       ('M1 wire lands','Red X9.55, blue X7.05. Both Y30.45. Floating pair.'),
       ('Battery','X0.65 to 49.15, Y50.80 to 67.80. 3.00 maximum.')],.26,7.3,10.2)
    band(246,196,160,'Acceptance checks')
    paras(247,213,156,'Check the four bare lands and verify the two pilots. Measure pogo travel with the cable dead. The right frame ledge supports the board under the probes.\n\nConfirm the narrow rail, milling radii, controlled sections, panel support and lead-free profile with the assembler. Trial the radio seat and Core shield before fitting a live panel. Check the battery bay with a rigid gauge.',10.6,D,6.0)

def flex():
    header('F1-B   /   Coded display jumper','Viewed from the common contact face. A mates with J1 and P with the panel. Geometry from the P63 flex source.','15 : 1 flat   /   A3   /   mm')
    x,y,k=33,57,15
    xpt=lambda x0:x+(x0+6)*k
    ypt=lambda y0:y+y0*k
    box(x,y,12*k,L*k,LITE)
    for y0 in [0,L-tips[1]]:box(x,ypt(y0),12*k,3.65*k,BLUE)
    box(x,ypt(3.65),12*k,5.10*k,M)
    for n,(a,b),(c,d),w in segments:
        line(xpt(a),ypt(b),xpt(c),ypt(d),A if n==G else S,w*k)
    for a,b,w,h in vias:
        circ(xpt(a),ypt(b),w*k/2,A)
        circ(xpt(a),ypt(b),h*k/2,P)
    for end,contacts in lands.items():
        for i,(n,a,b,w,h) in contacts.items():
            box(xpt(a-w*.5),ypt(b-h*.5),w*k,h*k,RUST if n=='ID1_OPEN' else OR,D,.16)
            if i%2 or (end=='A' and i in (18,20)):
                txt(xpt(a),ypt(b)+1,i,7.4,P if n=='ID1_OPEN' else D,True,'center')
    box(x,y,12*k,L*k,None,D,.48)
    dim(x,x+180,y-14,'12.00',y)
    dim(y,y+L*k,20,'12.40',x,True)
    for lo,hi in [(0,tips[0]),(tips[0],L-tips[1]),(L-tips[1],L)]:dim(ypt(lo),ypt(hi),223,f'{hi-lo:.2f}',x+180,True)
    txt(x,y-3,'A39     /     HOST',9,A,True);txt(x+180,y-3,'A1',9,A,True,'right')
    txt(x,ypt(L)+6,'P1     /     DISPLAY',9,A,True);txt(x+180,ypt(L)+6,'P39',9,A,True,'right')
    txt(x,260,'Front copper and cover zones   /   Ground backing omitted here',10,D,True)
    txt(x,268,'GND returns in teal. ID1 open at A20 in red. See F1-network.csv for the full network.',9.7,S)
    band(236,36,171,'Contacts and layer construction')
    rows(236,52,171,[
        ('Both ends','39 positions. Centers at 0.30 pitch. Width across centers 11.40.'),
        ('Alternate fingers','Width 0.28. Odd Y0.30 to 1.00, even Y1.10 to 2.10 from tip.'),
        ('Edge','Minimum nominal finger to profile 0.16. Verify registration.'),
        ('Stiffeners','Back of both tips, 3.65 long. Total 0.20 including build-up.'),
        ('Free web','0.13 design thickness, 5.10 free between stiffeners.'),
        ('Connections','P matches A(40 - P) except local IDs. A18 GND, A20 open.'),
        ('Panel grounds','P20 and P22 remain grounded. Never substitute plain ribbon.'),
        ('Ground vias','10 x 0.20 drill, 0.40 pad. No via in the free bend zone.')],.25,7.55,10)
    band(236,118,171,'Installed neutral axis   /   12 : 1')
    j=model['jumper']
    r=j['radius'];theta=math.radians(j['degrees_per_arc']);rise=j['z1']-j['z2']
    assert abs(2*r*theta-5.1)<1e-7 and abs(2*r*(1-math.cos(theta))-rise)<1e-7
    sc=12.;xx=247.;yy=174.
    def arc(t):return r*math.sin(t),r*(1-math.cos(t))
    a=[arc(theta*i/72) for i in range(73)]
    b=[(2*a[-1][0]-u,rise-v) for u,v in a[::-1]]
    end=j['projection']
    chain=[(0.,0.)]+[(tips[0]+u,v) for u,v in a+b[1:]]+[(end,rise)]
    for (u,v),(c,d) in zip(chain,chain[1:]):line(xx+u*sc,yy-v*sc,xx+c*sc,yy-d*sc,A,.13*sc)
    for i,jj,v in [(0,3.65,0),(end-3.65,end,rise)]:
        box(xx+sc*i,yy-(v+.135)*sc,(jj-i)*sc,.07*sc,D)
    txt(250,166,'A   /   Z4.215',10,D,True)
    txt(388,145,'P   /   Z2.365',10,D,True,'right')
    line(285,153,298,153);txt(285,149,'2 x R3.348',10,A,True)
    dim(xx,xx+sc*end,187,'11.921 projected')
    dim(yy-rise*sc,yy,400,'1.85',xx+sc*end,True)
    rows(236,202,171,[('Installed axes','X24.90, Y29.152 to 41.073 in the carrier frame.'),
        ('Equal tangent arcs','43.64 degrees per arc. Check neutral position and actual bend limit.'),
        ('Gold side','Toward glass at both sockets. Inspect latch closure and seating.')],.26,8.2,10.2)
    band(236,229,171,'Before accepting artwork')
    paras(237,245,168,'Order as a separate polyimide job. Confirm the finished contact thickness, gold finish, stiffener and coverlay registration, allowed static bend, adhesive and cable stops. Test a cold coupon at both ends. Use the P63 Gerbers and electrical map together.',10.8,RUST,6.2)

from stations import setups, contacts, fences, jx
def workholding():
    header('Two independent module stops','Fixture plans viewed from the operator. Origin at the virtual carrier corner. The Core fixture mirrors X. Arrows point up the device.','2.4 : 1 plans   /   A3   /   mm')
    proof=json.loads((O/'fixture-check.json').read_text())
    for j,(name,s) in enumerate(setups.items()):
        x,y,sc=29+j*149,61,2.4
        band(x-13,36,141,('A    /    Core     +     F face down' if j==0 else 'B    /    Radio     +     B face down'))
        box(x-4.1*sc,y-5.9*sc,58*sc,60.2*sc,LITE,S,.26,4.)
        box(x,y,49.8*sc,49.8*sc,P,GR,.22,.7*sc)
        for a,b in fences:circ(x+jx(a,s)*sc,y+b*sc,sc,S)
        for i,(a,b,r) in enumerate(s['tips']):
            u,v=x+jx(a,s)*sc,y+b*sc
            circ(u,v,sc*r,A)
            txt(u+3.2 if u<x+100 else u-3.2,v+1,str(i+1),10,D,True,'left' if u<x+100 else 'right')
        a,b=s['m'];u,v=s['span']
        xx,yy=x+jx(a,s)*sc,y+b*sc
        box(xx-u*sc/2,yy-v*sc/2,u*sc,v*sc,OR,RUST,.18,1.)
        txt(xx,yy+1,'U4' if j else 'U1',10,D,True,'center')
        line(x-2*sc,y+9*sc,x-2*sc,y+sc,A,.36)
        poly([(x-2.7*sc,y+1.5*sc),(x-1.3*sc,y+1.5*sc),(x-2*sc,y-.5*sc)],A)
        dim(x,x+49.8*sc,185,'49.80',y+49.8*sc)
        k=[v for v in proof['fixtures'] if v['plate']==name]
        band(x-13,196,141,'Tip       Fixture X, Y                     Diameter        Nearest clear')
        rows(x-13,212,141,[(str(i+1),f"{a['fixture_x']:6.2f} ,  {a['fixture_y']:6.2f}                    Ø{a['contact_diameter']:.2f}                     {a['nearest_margin']:.2f}") for i,a in enumerate(k)],.13,7.2,10)
        paras(x-12,240,140,f"Gold support center   X{jx(s['m'][0],s):.2f}   Y{b:.2f}     /     {u:.1f} x {v:.1f}    /    stop Z{2+s['riser']+s['shim']:.2f}.",10.2,A)
        paras(x-12,249,137,('Flip the board left to right. The can faces the support. Inspect the 0.05 flange gap without flexing the shield. Solder the exposed castellations.' if j==0 else 'Place the board display side down, on the three supports. Support U4 from beneath, clear of its antenna. Centre and tack before completing links.'),10.1,D,5.3)
    band(313,36,93,'Reference from plate bottom')
    rows(313,52,93,[('Base','2.00 thick'),('3 tips','Z5.00, coplanar'),('A pedestal','Z3.30 + 0.30 shim'),('B pedestal','Z4.80 + 0.30 shim'),('A stop','1.40 below F'),('B stop','0.10 above B')],.36,8.,10.2)
    band(313,105,93,'Setting procedure')
    paras(314,121,91,'Measure the carrier at the feet with the actual mask and finish. Measure both modules. Select shims from the actual step heights. Check level at each corner with an indicator.\n\nSeat with almost no force. Tack two opposite corners, recheck Z and XY, then the other corners. Inspect every pin and retest after cooling.\n\nUse a stable, insulated, heat-resistant fixture for soldering. Printed parts are for cold trials. The shim is a separate part in each STEP.',10.8,D,5.9)
    paras(314,245,90,'Reject rocking, bow and contact with the carrier edges. Check the 1.04 rail before rework.',10.5,RUST,5.8)

def dock():
    header('Rear contacts and insulating cover','As viewed from the rear, switch edge up. Use the case corner for the lid. Use the carrier corner for the copper. The cable pin face is mirrored.','A3   /   mm')
    band(15,36,140,'Lid   /   rear   /   2.20 : 1')
    x,y,k=24,59,2.2
    box(x,y,54.1*k,74.5*k,M,D,.32,2.7*k)
    dim(x,x+54.1*k,52,'54.10',y);dim(y,y+74.5*k,16,'74.50',x,True)
    circ(x+20.27*k,y+13.40*k,k*2.15,LITE,S,.2)
    circ(x+20.27*k,y+13.40*k,k*1.55,P,D,.2)
    for y0 in [48.22,49.94]:circ(x+50.03*k,y+y0*k,k*.62,OR,D,.2)
    for _,y0,_,_ in contacts:circ(x+47.6*k,y+(y0+4.20)*k,k*.8,P,D,.2)
    circ(x+50.35*k,y+24.66*k,k*.95,P,D,.2)
    box(x+49.4*k,y+31.13*k,k*1.9,k*2.3,P,D,.2,k*.94)
    line(x+46*k,y+27.6*k,x+31*k,y+27.6*k,A)
    txt(x+30*k,y+27.6*k+1,'J4',11,A,True,'right')
    rows(15,235,140,[('Printed lid','0.80 ribbed. Corners R2.70.'),
      ('Key center','X20.27 Y13.40, Ø3.10 disk, Ø4.30 opening.'),
      ('Indicators','X50.03 Y48.22 and 49.94. Ø1.24.')],.26,9.4)
    band(163,36,116,'Contact detail   /   rear   /   13 : 1')
    x,y,k=184,75,13
    for (n,b,net,d),label in zip(contacts,['4   GND','3   D+','2   D-','1   5V']):
        t=y+(b-20.46)*k
        box(x-.95*k,t-.7*k,1.9*k,1.4*k,OR,RUST,.15)
        circ(x,t,.8*k,None,D,.35)
        circ(x,t,.4445*k,M,A,.14)
        circ(x,t,.2415*k,D)
        txt(274,t+1.2,label,11,D,True,'right')
    u=x+2.75*k
    circ(u,y,.95*k,LITE,S,.22);circ(u,y,.9*k,None,A,.22)
    box(u-.95*k,y+6.47*k,1.90*k,2.30*k,LITE,S,.22,.94*k)
    circ(u,y+7.62*k,.9*k,None,A,.18)
    dim(x,u,51,'2.75',y-12)
    dim(y,y+7.62*k,239,'7.62',None,True)
    rows(163,201,116,[('Lid holes','Ø1.60, X47.60, pitch 2.54'),
      ('Lid Y','24.66, 27.20, 29.74, 32.28'),
      ('Guides','X50.35, Y24.66 and 32.28'),
      ('Pilot fit','Ø1.90 and 1.90 x 2.30 slot'),
      ('Carrier','X45.45, Y20.46 to 28.08'),
      ('Lands','1.90 x 1.40, bare, no paste')],.29,9.5)
    band(288,36,118,'Probe head   /   held against the rear')
    rows(288,54,118,[('Probe','4 x Mill-Max 0955, solder cup'),('Depth','2.60 from back to pad plane'),
        ('Projects','3.45 GND, 3.30 data, 3.15 VBUS'),('Stroke','0.85 / 0.70 / 0.55 compressed'),
        ('Pilots','Ø1.80 x 1.45. Cable side only.'),('Head blank','4.70 thick. Pot in Ø1.30 bores.'),
        ('Offset','0.20 maximum combined radial target')],.29,9.5)
    paras(289,125,115,'Align the barrels on a gauge and pot from the wire side. Keep adhesive out of the plungers. The barrels enter the guide. Set protrusion from the finished mating face.\n\nCheck all four spring travel values and contact forces. Support the frame while retaining the head. Check the ground lead and last-to-connect 5 V with a meter. Use strain relief on the cable.',10.6,D,6.)
    band(288,206,118,'Bench use only')
    paras(289,222,115,'Connect and remove without power. Verify the key, polarity and insulation. Keep the data pair short and twisted. Use a current-limited source. Test charging and USB full-speed transfer separately.',10.6,RUST,6.)

carrier()
flex()
workholding()
dock()
dest=O/'P63-board-and-fixtures.pdf'
doc.set_metadata({'title':'P63 / Carrier, F1, tooling and contact head','author':'OSM Hardware'})
doc.set_toc([[1,s,i+1] for i,s in enumerate(['Carrier','F1-B jumper','Set the two modules','J4 and lid'])])
doc.save(dest,garbage=4,deflate=True,no_new_id=True)
doc.close()
with fitz.open(dest) as review:
    assert len(review)==4
    for i,(p,key) in enumerate(zip(review,['49.80','12.40','3.60','2.60'])):
        assert key in p.get_text(),(i,key)
        assert all(p.rect.contains(fitz.Rect(*k[:4])) for k in p.get_text('words'))
        p.get_pixmap(matrix=fitz.Matrix(1.4,1.4)).save(T/f'sheet-{i+1}.png')
print(dest,sha(dest))
