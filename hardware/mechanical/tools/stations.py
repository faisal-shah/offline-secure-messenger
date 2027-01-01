"""The two independent assembly setups. Units in mm, XY in the rear-view PCB frame.
For the Core carrier flip the board about Y. The mirrored mark is on the plate.
"""
from pathlib import Path
root=Path(__file__).resolve().parents[1]
# x, y, tip radius. Keep pads and silkscreen clear on the supported face.
setups={
    'A-Core':dict(touch='F',flip=True,
                  tips=[(1.90,18.15,.85),(38.15,1.42,.56),(47.60,30.85,.90)],
                  m=(32.40,14.60),span=(11.,9.),riser=1.30,shim=.30),
    'B-Radio':dict(touch='B',flip=False,
                  tips=[(2.10,25.90,.90),(18.05,3.42,.80),(47.60,17.76,.90)],
                  m=(7.05,6.60),span=(6.,8.),riser=2.80,shim=.30)
}
# Coordinates of edge fences. Keep clear of the antenna nose, solderable edges and slides.
fences=[(-1.,15.),(-1.,37.),(50.94,18.),(50.94,38.),
        (7.,50.8),(44.5,50.8)]
def jx(x,s):
    return 49.8-x if s['flip'] else x
# Contact row belongs to the device. All spring hardware belongs to a removable fixture.
# A free length of 3.30 reaches through the integral guide with the 0.889 barrel recessed.
contacts=[
  (4,20.46,'GND',.85),
  (3,23.00,'USB_DP',.70),
  (2,25.54,'USB_DM',.70),
  (1,28.08,'VBUS',.55)]
