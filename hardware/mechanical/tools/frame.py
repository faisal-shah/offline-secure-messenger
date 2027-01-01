"""P63 enclosure. Dimensions in mm, PCB rear view, Y down.
Design Z=0 is 0.15 mm inside the cover. The final STEP export translates
everything by +0.15 so its origin is at the outer face of the window.
"""
from build123d import *

# No electrical changes. This module has no dependency on the viewer or pcbnew.
post_sites = [(13.50,18.90,1.05),(25.1,26.90,.78),(13.90,28.90,.85)]
pad_sites = [(2.1,18.1,1.),(2.9,27.9,1.),(2.3,40.9,1.),(47.5,17.7,1.),(47.9,24.3,1.),
             (46.9,31.9,1.),(45.45,41.2,1.),(15.75,7.75,1.),(44.6,2.9,1.)]
plug_pts = [(45.45,y) for y in [20.46,23.,25.54,28.08]]
slide_centres = [44.65,20.66]

def flat(x,y,z,u,v,w,r=0):
    solid=Box(u-x,v-y,w-z)
    if r:
        solid=fillet(solid.edges().filter_by(Axis.Z),r)
    return Pos((x+u)/2,-(y+v)/2,(z+w)/2)*solid
def disk_at(x,y,z,u,r):
    return Pos(x,-y,(z+u)/2)*Cylinder(r,u-z)
def gate(a):
    assert a.is_valid and len(a.solids())==1
    assert len(a.faces())>=3 and a.volume>.0001
    return a
def join(a,*b):
    return gate(a.fuse(*b).clean())
def mill(a,*b):
    return gate(a.cut(*b).clean())
def aperture(z,w,off=0):
    return flat(-1.05-off,-2.52-off,z,50.85+off,69.20+off,w,1.60+off)
def outer(z,w):
    return flat(-2.15,-4.20,z,51.95,70.30,w,2.70)
def rail(z,w):
    return mill(outer(z,w),aperture(z-.3,w+.3))
def bezel():
    return rail(.30,1.55)
def cut_lens():
    return flat(-2.05,-4.10,-.15,51.85,70.20,.25,2.60)
def glass_bond(z,w):
    # .70 wide, .15 set back on both sides of a minimum 1 mm overlap.
    return mill(aperture(z,w,.85),aperture(z-.04,w+.04,.15))
def tape_rear():
    # Maintain a continuous U around the sides. Two slot interruptions
    # leave one isolated centre strip. Stay on top of the antenna relief.
    a=mill(flat(-1.99,-4.04,5.25,51.79,70.14,5.35,2.54),
           flat(-1.24,-3.27,5.22,51.04,69.39,5.39,1.90))
    b=a.cut(*(flat(x-2.82,-5,5.20,x+2.82,-2.3,5.4) for x in slide_centres))
    assert b.is_valid and len(b.solids())==2
    return b

def p_frame():
    z=1.65
    body=rail(z,5.25)
    cut=[flat(.45,-2.95,2.25,13.65,-1.5,5.6,.23)]
    tabs=[]
    for x in slide_centres:
        # Two rear-loading tracks. Inner flange limits the paddle.
        cut.extend([flat(x-2.58,-4.5,3.16,x+2.58,-2.32,5.55),
                    flat(x-4.22,-2.97,3.16,x+4.22,-1.9,5.55)])
        tabs.append(flat(x-4.24,-2.82,z,x+4.24,-.18,3.16,.20))
        # End blocks have a bridge to the track bed. This lets the cap
        # drop down before the board is seated. The lid captures the cap.
        for a,b in [(x-4.20,x-2.77),(x+2.77,x+4.20)]:
            tabs.append(flat(a,-1.54,z,b,-.20,5.21,.12))
    body=mill(body,*cut)
    # Ladder underside. The frame starts .40 behind the panel. Steps keep
    # the printed supporting web .10 below B except at the PSA bearings.
    ledges=[
     (-1.2,15.00,3.25,25.88), (-1.2,25.50,4.65,44.30),
     (45.12,13.50,50.99,38.15), (43.99,37.6,50.99,48.2),
     (13.54,-2.76,19.25,29.75),(39.95,-2.76,46.02,4.44),
     (12.73,26.26,47.05,32.75),(1.20,29.62,14.58,33.0),
     (2.70,15.12,14.31,17.24)]
    # The motor neck goes down to y=29. No ledge touches its boot.
    tabs.extend(flat(x,y,z,a,b,2.45,.32) for x,y,a,b in ledges)
    # Side datums. Leave .18 between the nominal board and location faces.
    for y in [17.6,31.3,42.10]:
        tabs.extend([flat(-1.32,y,z,-.18,y+2.45,3.53,.10),
                     flat(49.98,y,z,51.07,y+2.45,3.53,.10)])
    tabs.extend([flat(14.08,-2.76,z,15.42,-.18,3.45,.11),
                 flat(36.,-2.76,z,37.3,-.18,3.45,.11),
                 flat(-1.26,49.98,z,.24,50.58,3.40,.10),
                 flat(-.45,49.98,2.17,1.40,50.58,3.40,.10),
                 flat(48.25,49.98,z,51.00,50.57,3.40,.10)])
    return join(body,*tabs)

def slider(x,position=0.):
    x+=position
    return join(flat(x-2.99,-2.78,3.33,x+2.99,-1.78,5.05,.13),
        flat(x-1.48,-4.09,3.33,x+1.48,-2.54,5.05,.20),
        flat(x-1.65,-1.98,3.33,x-.85,-.18,5.05,.09),
        flat(x+.85,-1.98,3.33,x+1.65,-.18,5.05,.09))

def bores(z,w):
    return [disk_at(x,y,z,w,.80) for x,y in plug_pts]+[disk_at(48.2,20.46,z,w,.95),
            flat(47.25,26.93,z,49.15,29.23,w,.949)]
def insert_j4(z,w):
    return mill(flat(44.,18.50,z,49.77,30.04,w,.46),*bores(z-.1,w+.1))
def cap_sheet(t):
    a=outer(5.35,5.35+t)
    return mill(a,*bores(5.10,6.6),disk_at(18.12,9.20,5.10,6.6,2.15),
        *(disk_at(47.88,y,5.10,6.6,.62) for y in [44.02,45.74]))
def p_lid():
    a=cap_sheet(.8)
    # Deep rib lies inside the unused PCB notch, stopping above the flex.
    return join(a,insert_j4(3.85,5.43),flat(14.50,42.30,3.40,37.,49.25,5.4,.45),
                flat(17.65,34.72,4.40,32.15,42.3,5.4,.32),
                *(disk_at(x,y,3.65,5.43,r) for x,y,r in post_sites))

def print_pair():
    m=p_frame()
    m.label='P63  -  single load frame'
    c=p_lid()
    c.label='P63  -  inner rib and guide'
    b=bezel()
    b.label='P63  -  front ledge'
    return Compound(children=[m,c,b])
if __name__=='__main__':
    result=print_pair()
