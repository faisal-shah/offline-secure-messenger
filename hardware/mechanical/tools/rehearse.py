"""Five inert prints. Reproduces working clearance planes and hard silhouettes."""
from frame import *
def front_demo():
    face=flat(-2.15,-4.2,-.15,51.95,70.30,.30,2.70)
    return join(face,rail(.29,1.65),flat(-.755,-.82,.29,50.555,67.87,1.25,.2),
      flat(.28,45.0,1.1,40.8,67.5,1.45,.3),
      flat(10.85,37.86,1.1,40.8,53,1.45,.35),
      flat(4,66.1,1.18,37.6,68.38,1.45,.20),
      flat(.60,45.14,1.25,9.55,60.48,1.84,.2),
      flat(10.50,50.74,1.30,39.18,52.38,1.78,.05),
      flat(18.28,38.58,1.30,31.52,41.78,2.85,.10),
      flat(14.04,42.0,1.32,34.58,45.67,2.45,.25),
      flat(36.,40.88,1.30,37.48,44.66,2.45,.12))
def mid_demo():
    # Solid paddle positions. Functional forks are separate in the actual set.
    body=p_frame()
    for x in slide_centres:
        body=join(body,flat(x-2.56,-3.64,3.05,x+2.56,-2.20,5.24,.17),
                  flat(x-.73,-4.09,3.33,x+2.23,-3.12,5.05,.19))
    return join(body,*(disk_at(x,y,2.30,2.55,r) for x,y,r in pad_sites))
def board_demo():
    # Flat rear for the bed. Keep the .90 Core step, U4 nose, M1 neck,
    # guide, cable shoulders and support locations. No electronics or wires.
    slab=flat(0.,0.,2.55,49.8,49.8,5.10,.70)
    slab=mill(slab,flat(17.1,33.85,1.,32.7,51.,5.6,.7),
              flat(13.36,40.10,1.,38.10,52.,6.0,.70),
              flat(1.04,-4,1.,13.06,14.33,6.,.6),
              disk_at(8.3,22.50,1.,6.,4.90),
              flat(6.02,22.,1.,10.58,29.,5.35,.62),
              flat(43.68,18.18,3.55,50.55,30.36,5.5,.49),
              *(disk_at(x,y,3.55,5.45,r+.32) for x,y,r in post_sites))
    # The radio has no load path to the real PCB through these hidden fillets.
    return join(slab,flat(20.40,4.6,1.65,44.4,24.6,2.85,.42),
                flat(1.25,-2.53,2.65,12.85,14.79,5.10,.25))
def lid_demo():
    return join(p_lid(),*tape_rear().solids(),disk_at(8.30,22.5,2.25,5.45,4.20),
        flat(6.50,25.45,3.19,10.10,28.50,5.45,.12))
def cell_demo():
    return flat(.65,50.80,2.25,49.15,67.80,5.35,.75)
def rehearsal():
    return [front_demo(),mid_demo(),board_demo(),cell_demo(),lid_demo()]
