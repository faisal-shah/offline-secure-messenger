"""OSM P63 printed case. Linear transverse compliance of the unsupported sheets.
Execute from hardware. Geometry is in mm in PCB plan view, force in N, elastic moduli
in N/mm^2. Elmer Smitc orders the DOFs as w followed by two rotations.
No contact, pouch stiffness, OLED substrate, pre-bow or peel strength is assumed.
"""
from pathlib import Path
import hashlib, os, subprocess, re, json, csv, shutil, sys
import xml.etree.ElementTree as ET
import numpy as np
import gmsh

here = Path(__file__).resolve().parents[1]
out = here/'results'
work = here.parent/'build'/'stiffness'
out.mkdir(exist_ok=True)
work.mkdir(exist_ok=True,parents=True)
# The mesh uses the approximate tape centre line as the support. Positive w goes inward.
XA, YA = 18.12, 9.20
holes = [(45.45,y,.80) for y in (20.46,23.,25.54,28.08)]
holes += [(48.20,20.46,.95),(47.88,44.02,.62),(47.88,45.74,.62)]
# Radius is the footprint of the compliant load path, not a point spring.
seats = [(13.50,18.90,1.05),(25.1,26.90,.78),(13.90,28.90,.85)]
# Board feet at edge-referenced shelves. k_r accounts for the longer shelf at SW3.
feet = [(2.1,18.1,1.),(2.9,27.9,1.),(2.3,40.9,1.),(47.5,17.7,1.),(47.9,24.3,1.),
        (46.9,31.9,1.),(45.45,41.2,1.),(15.75,7.75,1.),(44.6,2.9,1.)]
foot_ratios=[1,1,1,1,1,1,.7,.1,.32]
loads = {'centre':(24.9,33.05,6.), 'key':(18.12,9.20,6.), 'cell':(25.,58.30,6.),
         'module':(32.40,14.60,6.),'link':(25,43.60,6.),'port':(46.2,24.27,5.0),
         'touch':(24.9,33.05,6.),'square':(20.,20.,100.)}
for i,seat in enumerate(seats,1):loads['post'+str(i)]=seat

def run(d,cmd,log):
    env={**os.environ,'OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','MKL_NUM_THREADS':'1',
         'HOME':str(work),'TEMP':str(work),'TMP':str(work)}
    with (d/log).open('w') as stream:
        a=subprocess.run([shutil.which(cmd[0]) or cmd[0], *cmd[1:]],cwd=d,stdout=stream,stderr=subprocess.STDOUT,env=env)
    s=(d/log).read_text(errors='replace')
    if a.returncode or re.search(r'Fatal:|ERROR::|FAILED TO SOLVE',s,re.I):
        raise RuntimeError(' '.join(cmd)+'\n'+s[-1500:])
    return s

def mesh(d,h,load,model):
    """Conforming planar Gmsh mesh. Preserve free edges of the holes and split
    surfaces at the load and bearing circles. Classify after all booleans."""
    rear=model not in ('front','square','board')
    support=model in ('web','board')
    gmsh.initialize([],readConfigFiles=False)
    try:
        g=gmsh.model
        g.add('case'); o=g.occ
        gmsh.option.setNumber('General.Terminal',0)
        gmsh.option.setNumber('Mesh.Algorithm',6)
        gmsh.option.setNumber('Mesh.MeshSizeMax',h)
        gmsh.option.setNumber('Mesh.MeshSizeMin',h*.28)
        gmsh.option.setNumber('Mesh.MinimumCirclePoints',18)
        gmsh.option.setNumber('Mesh.MeshSizeFromCurvature',14)
        def disk(x,y,r): return (2,o.addDisk(x,y,0,r,r))
        def rect(x0,y0,x1,y1,r=0):
            return (2,o.addRectangle(x0,y0,0,x1-x0,y1-y0,roundedRadius=r))
        if model=='square':
            shape=[rect(0,0,40,40)]
        elif model=='board':
            # Simplified outer radii on the measured cutouts. A single material
            # models the finished laminate. The modules do not bridge the holes.
            plate=rect(0,0,49.8,49.8,.70)
            cutters=[rect(1.04,-2,13.06,14.33,.60),rect(21.3,5.65,43.5,23.55,.6),
                     disk(8.3,22.50,4.90),rect(6.02,21.,10.58,29.,.62),
                     rect(17.1,33.85,32.70,51,.70),rect(13.36,40.1,38.1,51,.70)]
            shape=o.cut([plate],cutters)[0]
        else:
            # Nominal support lines inside frame. Aperture corner radius 1.6.
            shape=[rect(-1.55,-3.02,51.35,69.70,2.10)]
        if rear:
            hh=[disk(*p) for p in holes]+[disk(XA,YA,2.15),
               rect(47.25,26.93,49.15,29.23,.949)]
            shape=o.cut(shape,hh)[0]
        o.synchronize()
        curves=set(abs(t) for dim,t in g.getBoundary(shape,combined=True) if dim==1)
        # Outer rim found geometrically, even when a pressure patch crosses it.
        aux=[]
        X,Y,R=loads[load]
        if load!='square' and not load.startswith('post'):aux.append(disk(X,Y,R))
        if model=='board':aux.extend(disk(*a) for a in feet)
        if support:aux.extend(disk(*a) for a in seats)
        if model=='web':
            aux.extend([rect(14.5,42.3,37.0,49.25,.45),rect(17.65,34.72,32.15,42.30,.32)])
        if aux:
            allparts,mapping=o.fragment(shape,aux)
            plate=set(mapping[0])
            o.remove(list(set(allparts)-plate),recursive=True);o.synchronize()
            shape=list(plate)
        curves=set(abs(t) for _,t in g.getBoundary(shape,combined=True))
        def outer(tag):
            if model in ('square','board'):return True
            x,y,_,u,v,_=g.getBoundingBox(1,tag)
            return x< -1.3 or y< -2.9 or u>51.1 or v>69.45
        rim=[t for t in curves if outer(t)]
        assert len(rim)>=4
        g.addPhysicalGroup(1,rim,91,'Rim')
        g.addPhysicalGroup(2,[t for _,t in shape],1,'Sheet')
        g.mesh.generate(2)
        nodes,xyz,_=g.mesh.getNodes()
        pts=xyz.reshape(-1,3)[:,:2]
        lut=np.full(int(nodes.max())+1,-1,int)
        lut[nodes]=np.arange(len(nodes))
        def elems(kind,t=-1):
            _,a=g.mesh.getElementsByType(kind,t)
            ids=lut[a]
            assert np.all(ids>=0)
            return ids.reshape(-1,{1:2,2:3}[kind])
        tri=elems(2)
        rim2=np.vstack([elems(1,c) for c in rim])
        assert len(tri)>200
    finally:
        gmsh.finalize()
    p=pts[tri]
    x,y=p.mean(axis=1).T
    a,b=p[:,1]-p[:,0],p[:,2]-p[:,0]
    area=(a[:,0]*b[:,1]-a[:,1]*b[:,0])/2
    assert area.min()>0
    loaded=(x-X)**2+(y-Y)**2<=R**2
    region=np.zeros(len(area),int)
    if support:
        for ix,(a,b,r) in enumerate(seats):
            region[(x-a)**2+(y-b)**2<=r**2]=ix+1
    if model=='board':
        for ix,(a,b,r) in enumerate(feet):
            region[(x-a)**2+(y-b)**2<=r**2]=10+ix
    if model=='web':
        region[(x>=14.5)&(x<=37)&(y>=42.30)&(y<=49.25)]=7
        region[(x>=17.65)&(x<=32.15)&(y>=34.72)&(y<42.30)]=9
    tags=10+region*2+loaded
    # Label the final linear cells by material and load. ASCII Gmsh 2.2 keeps
    # the physical names portable, even for very narrow annular regions.
    names={int(t):'Face'+str(t) for t in np.unique(tags)}
    with (d/'plate.msh').open('w') as stream:
        write=stream.write
        write(f'$MeshFormat\n2.2 0 8\n$EndMeshFormat\n$PhysicalNames\n{len(names)+1}\n1 91 "Rim"\n')
        for t,n in names.items():write(f'2 {t} "{n}"\n')
        write(f'$EndPhysicalNames\n$Nodes\n{len(pts)}\n')
        for i,(xx,yy) in enumerate(pts,1):write(f'{i} {xx:.11g} {yy:.11g} 0\n')
        write(f'$EndNodes\n$Elements\n{len(tri)+len(rim2)}\n')
        for i,(j,k) in enumerate(rim2+1,1):write(f'{i} 1 2 91 91 {j} {k}\n')
        for i,((j,k,l),t) in enumerate(zip(tri+1,tags),1+len(rim2)):
            write(f'{i} 2 2 {t} {t} {j} {k} {l}\n')
        write('$EndElements\n')
    run(d,['ElmerGrid','14','2','plate.msh','-autoclean','-silent'],'grid.log')
    m=(d/'plate/mesh.names').read_text()
    ids={key:int(val) for key,val in re.findall(r'\$\s*(\w+)\s*=\s*(\d+)',m)}
    assert set(ids)>={'Rim',*names.values()},m
    return pts,tri,area,tags,region,loaded,ids,names

def solve(name,model='square',load='square',h=1.15,th=.40,E=20000.,nu=.20,bc='hinge',k=0.,F=1.,save=False):
    d=work/name
    d.mkdir(parents=True,exist_ok=True)
    pts,tri,area,tags,region,loaded,ids,names=mesh(d,h,load,model)
    pressure=F/area[loaded].sum()
    blocks=[]
    for i,(tag,n) in enumerate(names.items(),1):
        r=(tag-10)//2
        # Spring k is per support in N/mm. Calibrate on true meshed pad area.
        ks=k/area[region==r].sum() if 1<=r<=6 and model!='board' else 0
        if r>=10:ks=k*foot_ratios[r-10]/area[region==r].sum()
        local=th
        if r==7:local=th+1.95
        if r==9:local=th+.95
        blocks.append(f"""
Body {i}
  Target Bodies(1) = {ids[n]}
  Equation = 1
  Material = {i}
  Body Force = {i}
End
Material {i}
  Youngs Modulus = {E}
  Poisson Ratio = {nu}
  Thickness = {local}
  Density = 1.0
End
Body Force {i}
  Pressure = {pressure if tag%2 else 0.0}
  Spring = Real {ks}
End
""")
    clamp='  Deflection 2 = 0.0\n  Deflection 3 = 0.0' if bc=='fixed' else ''
    bound='' if model=='board' else f"""Boundary Condition 1
  Target Boundaries(1) = {ids['Rim']}
  Deflection 1 = 0.0
{clamp}
End"""
    (d/'case.sif').write_text(f"""Header
  CHECK KEYWORDS Warn
  Mesh DB "." "plate"
End
Simulation
  Max Output Level = 4
  Coordinate System = Cartesian 2D
  Simulation Type = Steady State
  Steady State Max Iterations = 1
  Output Intervals = 1
End
Solver 1
  Equation = Elastic Plates
  Procedure = "Smitc" "SmitcSolver"
  Variable = Deflection
  Variable DOFs = 3
  Linear System Solver = Direct
  Linear System Direct Method = UMFPACK
  Calculate Loads = Logical True
End
Solver 2
  Exec Solver = After All
  Equation = "Output"
  Procedure = "ResultOutputSolve" "ResultOutputSolver"
  Output File Name = "bending"
  Vtu Format = Logical True
  Binary Output = Logical False
  Save Geometry IDs = Logical True
End
Equation 1
  Active Solvers(2) = 1 2
End
{bound}
"""+''.join(blocks))
    log=run(d,['ElmerSolver','case.sif'],'solve.log')
    vtu=list(d.rglob('bending*.vtu'))
    if not vtu:raise RuntimeError(log[-1300:])
    vt=ET.parse(vtu[0])
    def data(a):return np.fromstring(a.text,sep=' ').reshape(-1,int(a.get('NumberOfComponents','1')))
    fields={v.get('Name').lower():data(v) for v in vt.findall('.//PointData/DataArray')}
    xy=data(vt.find('.//Points/DataArray'))[:,:2]
    from scipy.spatial import cKDTree
    gap,idx=cKDTree(xy).query(pts)
    assert gap.max()<.0001 and len(set(idx))==len(pts)
    w=fields['deflection'][idx,0]
    peak=int(w.argmax())
    assert w[peak]>0
    means=(w[tri]).mean(axis=1)
    def average(mask):
        return float(np.average(means[mask],weights=area[mask]))
    rim=-float(fields['deflection loads'][idx,0].sum())
    support=0.
    if model=='board':
        support=sum(average(region==i+10)*k*c for i,c in enumerate(foot_ratios))
    elif k:
        support=sum(average(region==i+1)*k for i in range(len(seats)))
    assert abs(rim+support-F)<.00025,(name,rim,support)
    avg=[average(region==i+1) for i in range(len(seats))] if model in ('web','board') else []
    print(name,len(w),f'{w[peak]*1000:.3f} um',pts[peak].round(1),f'Rim {rim:.3g} seat {support:.3g}',flush=True)
    ref=0
    if model=='square':
        D=E*th**3/(12*(1-nu**2))
        theory=(.00406235 if bc=='hinge' else .0012653)*pressure*40**4/D
        ref=theory
        print('Theory:',theory,'FE/Error:',w.max()/theory-1,flush=True)
    result=dict(name=name,model=model,load=load,mesh_mm=h,thickness_mm=th,E_MPa=E,nu=nu,bc=('feet' if model=='board' else bc),k_Nmm=k,force_N=F,
                nodes=len(pts),triangles=len(tri),area_mm2=float(area.sum()),load_mm2=float(area[loaded].sum()),
                rim_N=rim,foundation_N=support,balance_err_N=abs(rim+support-F),w_max_mm=float(w.max()),
                max_xy=pts[peak].tolist(),pads=avg,reference_mm=ref)
    (d/'info.json').write_text(json.dumps(result,indent=2)+'\n')
    np.savez_compressed(d/'field.npz',pts=pts,tri=tri,w=w,rot=fields['deflection'][idx,1:],
                        region=region,loaded=loaded)
    return result
