"""Fit-kit, sheet cutters, head registration and dry travel checks from hardware/."""
from assemble import *
from rehearse import rehearsal
import struct, ezdxf
from math import pi
practice=here/'practice'
practice.mkdir(exist_ok=True)
db={'stl':{},'dxfs':{},'fit':[],'contacts':[],'travel':{}}
def assert_free(a,b,k):
    v=over(a,b)
    assert v<1e-5,(k,v)
    return round(v,8)
def place(a,tag,tint):
    a=leaf(a)
    a.label=tag
    a.color=Color(tint)
    a.move(Location((0,0,.15)))
    return a
def write_piece(a,tag,make=True,flip=False,dest=case,stp=True):
    gate(a)
    print(tag,round(a.volume,3),flush=True)
    if stp:
        b=place(a,tag,green)
        assert export_step(b,dest/(tag+'.step'))
    if make:
        sh=leaf(a)
        if flip:sh=sh.rotate(Axis.Y,180)
        sh=sh.translate(-sh.bounding_box().min)
        stl=dest/(tag+'.stl')
        assert export_stl(sh,stl,tolerance=.0035,angular_tolerance=.12)
        raw=bytearray(stl.read_bytes())
        # The first chord of a circular part may miss the analytic extremum.
        offsets=[i+j for i in range(84,len(raw),50) for j in (12,24,36)]
        mins=[min(struct.unpack_from('<f',raw,j+t)[0] for j in offsets) for t in (0,4,8)]
        for j in offsets:
            for t,val in enumerate(mins):
                v=struct.unpack_from('<f',raw,j+4*t)[0]-val
                struct.pack_into('<f',raw,j+4*t,0. if abs(v)<1.e-6 else v)
        stl.write_bytes(raw)
        db['stl'][tag]={'size':[round(v,6) for v in sh.bounding_box().size],
            'volume_mm3':float(a.volume),'flip':flip,'file':stl.relative_to(here).as_posix()}
def cutter(tag,sh,n,mask=False):
    # Projection of the bottom face. Keep closed loops on the CUT layer.
    output=ExportDXF()
    output.add_layer('CUT')
    wires=[]
    for solid in sh.solids():
        face=sorted(solid.faces().filter_by(Axis.Z),key=lambda f:f.center().Z)[0]
        for w in face.wires():
            wires.append(w)
            output.add_shape(w.translate((0,0,-face.center().Z)),layer='CUT')
    assert len(wires)==n,(tag,n,len(wires))
    if mask:
        output.add_layer('WINDOW_MARK_ONLY')
        face=flat(.1,.020415,0,49.7,66.080415,.01,.65).faces().sort_by(Axis.Z)[0]
        output.add_shape(face.outer_wire(),layer='WINDOW_MARK_ONLY')
    fp=case/(tag+'-mm.dxf')
    output.write(fp)
    doc=ezdxf.readfile(fp)
    assert doc.units==4 and not doc.audit().errors
    db['dxfs'][fp.name]={'cut_loops':n,'mark_only':int(mask),'mm':True}
def demo():
    shapes=rehearsal()
    labels=['A-Screen','B-Frame','C-PCBA','D-Inert-pack','E-Ribbed-back']
    for i,(sh,tag) in enumerate(zip(shapes,labels)):
        write_piece(sh,tag,True,i in (2,4),practice,False)
    # Seat from the open back. Treat lid and pack as one subassembly after
    # checking mutual clearance, since in use the cell is secured to the lid.
    for i,j in combinations(range(5),2):
        for gap in ([0.] if (i,j)==(3,4) else [0.,.20,.55,1.20,2.50,4.]):
            sh=shapes[j] if not gap else shapes[j].translate((0,0,gap))
            q=assert_free(shapes[i],sh,(i,j,gap))
            db['fit'].append([i,j,gap,q])
    pal=['#29424c',green,'#23766e','#dda24f','#436480']
    whole=group('P63 - inert', [place(s,n,c) for s,n,c in zip(shapes,labels,pal)])
    assert bounds(whole)==[-2.15,-4.2,0.,51.95,70.30,6.30]
    assert export_step(whole,practice/'P63-fit.step')
    print('Dry assembly',len(db['fit']),'poses / pairs',flush=True)

def base_parts():
    frame=p_frame()
    lid0=p_lid()
    window=cut_lens()
    bezel0=bezel()
    write_piece(frame,'31-Frame')
    write_piece(lid0,'P63-51-Back',True,True)
    write_piece(bezel0,'37-Ledge')
    write_piece(slider(44.65,.75),'32-Slider-2x')
    write_piece(window,'11-Window',False)
    write_piece(disk_at(18.12,9.20,5.15,5.95,1.55),'P63-34-Button')
    cutter('11-Window',window,1,True)
    cutter('37-Ledge',bezel0,2)
    cutter('13-Perimeter',glass_bond(.25,.30),2)
    cutter('38-Rear',tape_rear(),2)
    optical=flat(-.53,-.689585,.25,50.33,67.72,.30,.35)
    cutter('13-OCA',optical,1)
    for tag,sh in [('41-Foot-disks',Compound([disk_at(x,y,0,.1,r) for x,y,r in pad_sites])),
                   ('55-Post-disks',Compound([disk_at(x,y,0,.1,r) for x,y,r in post_sites]))]:
        cutter(tag,sh,len(sh.solids()))
    db['lengths']={'outer_mm':[54.10,74.50],'window_mm':[53.9,74.3],
          'ring_volume_mm3':bezel0.volume,'ledge_joint_mm2':glass_bond(1.55,1.65).volume/.1,
          'back_bond_mm2':tape_rear().volume/.10}
    # Check actual support of adhesive on front, rear and all nine seats.
    for tape,parts in [(glass_bond(.25,.3),[window,bezel0]),(glass_bond(1.55,1.65),[bezel0,frame]),
                       (tape_rear(),[frame,lid0])]:
        for shape in parts:
            v=over(tape.translate((0,0,-.01 if bounds(shape)[5]<=bounds(tape)[2]+.0001 else .01)),shape)
            full=.01*tape.volume/tape.bounding_box().size.Z
            assert abs(v/full-1)<.0003,(v,full)
    for x,y,r in pad_sites:
        witness=disk_at(x,y,2.42,2.44,r)
        assert abs(over(witness,frame)-witness.volume)<1e-5,(x,y)
    # The stem is 1.30 nominal. Both end stops and the central sweep are
    # checked with the play taken up on either side. Board leads stay fixed.
    for x,b in [(44.65,-.87),(20.66,-.97)]:
        n=0
        for v in (-.75,-.375,0.,.375,.75):
            stem=flat(x+v-.65,b,3.6,x+v+.65,b+1.5,4.70)
            for slack in [-.2,0.,.20]:
                cap=slider(x,v+slack)
                for obstacle in (frame,lid0,stem):assert_free(cap,obstacle,(x,v,slack))
                n+=1
        db['travel'][str(x)]=dict(poses=n,travel_mm=1.50,total_fork_play=.40,
               opening_half_extra_mm=round(2.58-1.48-.95,3))
    print('Tape, board and sliders verified',flush=True)

def testhead():
    cover=place(p_lid(),'-',green)
    for mode in ['Free','Seated']:
        head=import_step(case/('P63-J4-'+mode+'.step'))
        parts=list(head.children)
        assert len(parts)==9
        for i,q in enumerate(parts):
            if mode=='Seated':
                assert_free(cover,q,(mode,q.label))
                if 'plunger' in q.label.lower():
                    assert abs(bounds(q)[2]-3.70)<.001
            elif 'plunger' in q.label.lower():
                db['contacts'].append({'variant':'P63','name':q.label,'surface':6.30,
                    'free_projection_mm':round(6.30-bounds(q)[2],4),
                    'stroke_mm':round(3.70-bounds(q)[2],4)})
        for p,q in combinations(parts,2):
            assert_free(p,q,[p.label,q.label])
        if mode=='Free':
            write_piece(parts[0].solids()[0],'J4-Blank',True,True,stp=False)
    assert len(db['contacts'])==4
    print('Probe fit verified')
if __name__=='__main__':
    demo()
    base_parts()
    testhead()
    (pub/'fabrication.json').write_text(json.dumps(db,indent=2)+'\n')
