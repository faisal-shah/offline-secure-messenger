"""P63 high-speed straight-section sensitivity study. Run with NumPy and SciPy.
An electrostatic odd-mode approximation, intentionally independent of field-solver GUIs.
All linear inputs are micrometres. Units cancel in the two-dimensional energy integral.
The scripts do not assume the proposed mask profile matches the fabricator's.
"""
import csv,math
from pathlib import Path
import numpy as np
from scipy import sparse
from scipy.sparse.linalg import spsolve

def grid(marks,step,limit):
    # Conformal edges with a stretched open region. Resolve thin cover/dielectric steps.
    x=[0.]
    for v in sorted(set(marks)):
        if v>x[-1]:
            n=math.ceil((v-x[-1])/step)
            x.extend(np.linspace(x[-1],v,n+1)[1:])
    h=step
    while x[-1]<limit:
        x.append(x[-1]+h)
        h*=1.105
    return np.array(x)
def solve(h,t,width,pitch,er,coat,e_coat,guard=0,res=20,outer=25):
    # x=0 is the antisymmetry plane. Mirror trace is at -pitch/2 at -1 V.
    # y=0 is the perfect reference plane. Other far edges have zero normal flux.
    a,b=(pitch-width)/2,(pitch+width)/2
    step=h/res
    x=grid([guard/2,a,b,b+h],step,b+outer*h)
    y=grid([h,h+t,h+t+coat,2*h+t+coat],step,outer*h+t+coat)
    xx,yy=np.meshgrid(x,y)
    metal=(yy>=h)&(yy<=h+t)
    driven=metal&(xx>=a)&(xx<=b)
    fixed=(yy==0)|(xx==0)|(metal&(xx<=guard/2))|driven
    # Rectangular conductors and a planarized cover above and beside the copper.
    # Every cell contributes electric energy to each of its four edges.
    def capacitance(sub_eps,clad_eps):
        yc=(y[1:]+y[:-1])/2
        eps=np.where(yc<h,sub_eps,np.where(yc<h+t+coat,clad_eps,1.))[:,None]
        dx,dy=np.diff(x)[None,:],np.diff(y)[:,None]
        ex=.5*eps*dy/dx
        ey=.5*eps*dx/dy
        c=np.arange(fixed.size).reshape(fixed.shape)[:-1,:-1]
        step=len(x)
        u=np.concatenate([c,c+step,c,c+1]).ravel()
        v=np.concatenate([c+1,c+step+1,c+step,c+1+step]).ravel()
        wt=np.concatenate([ex,ex,ey,ey]).ravel()
        mat=sparse.coo_matrix((np.r_[wt,wt,-wt,-wt],(np.r_[u,v,u,v],np.r_[u,v,v,u])),
                shape=(fixed.size,fixed.size)).tocsr()
        free=np.flatnonzero(~fixed.ravel())
        phi=driven.astype(float).ravel()
        phi[free]=spsolve(mat[free,:][:,free],-(mat@phi)[free])
        assert phi.min()>-1e-8 and phi.max()<1+1e-8
        # C per length = epsilon_0 times the Dirichlet integral for unit potential.
        return 8.8541878188e-12*np.sum(wt*(phi[u]-phi[v])**2)
    c0=capacitance(1.,1.)
    c1=capacitance(er,e_coat)
    return 2/(299792458.*math.sqrt(c0*c1)),c1/c0

def study():
    # Each scenario is a uniform approximation. Actual necks, glass, bends, connector
    # pads and other routes are separate transitions. Guard models a grounded center strip.
    cases=[('DSI carrier',210.4,35,270,600,4.40,10,3.5,0),
           ('DSI neck',210.4,35,100,600,4.40,10,3.5,0),
           ('DSI Core escape',210.4,35,310,1000,4.40,10,3.5,0),
           ('Flex isolated pair',55,12,100,600,3.4,25.5,3.4,0),
           ('Flex with central ground',55,12,100,600,3.4,25.5,3.4,100),
           ('USB coupled section',210.4,35,250,420,4.40,10,3.5,0),
           ('USB Core escape',210.4,35,310,1000,4.40,10,3.5,0)]
    rows=[]
    for label,h,t,w,p,er,cover,ec,guard in cases:
        def z(hh=h,ww=w,n=18,ext=25):
            return solve(hh,t,ww,p,er,cover,ec,guard,res=n,outer=ext)
        coarse=z(n=13)[0]
        fine,k=z(n=26)
        wide=z(n=26,ext=45)[0]
        # Illustrative fabrication sensitivity only, separate perturbations from the nominal.
        low=z(.9*h,w+10)[0]
        high=z(1.1*h,w-10)[0]
        row=dict(section=label,dielectric_um=h,copper_um=t,width_um=w,centres_um=p,er=er,
                coating_um=cover,coating_er=ec,centre_ground_um=guard,Zdiff_ohm=round(fine,2),
                effective_er=round(k,3),grid_difference_ohm=round(abs(coarse-fine),3),
                boundary_difference_ohm=round(abs(wide-fine),3),
                thin_wide_ohm=round(low,2),thick_narrow_ohm=round(high,2))
        print(label,row['Zdiff_ohm'],row['thin_wide_ohm'],row['thick_narrow_ohm'],row['grid_difference_ohm'],flush=True)
        assert low<fine<high and 1<k<er+0.01
        rows.append(row)
    with Path('outputs/impedance.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
if __name__=='__main__':study()
