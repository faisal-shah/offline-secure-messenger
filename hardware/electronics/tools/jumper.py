"""F1 is a coded same-face 39-way cable. Dimensions in mm, viewed from the gold side.
Nominal 12.40 mm overall. The two Hirose sockets face each other. Physical lane i from the
display terminates at host contact 40-i. The 0.30 pitch remains constant at each contact.
The optional ground backing connects only positions grounded on the rigid board.
"""
from math import dist
from circuit import G,mate,panel
L=12.40
tips=(3.65,3.65)
outline=[(-6,0),(6,0),(6,L),(-6,L)]
lands={'A':{},'P':{}}
segments=[]
vias=[]
lengths={}
ties=(4,12,19,26,34)
assert all(panel[i-1]==G for i in ties)

def relief(i):
    # A 0.40 via behind the contact area requires local relief on its two neighbours.
    x=(i-20)*.30
    b=x+.065*((i-1 in ties)-(i+1 in ties))
    a=x+(.07 if i==1 else -.07 if i==39 else 0)
    if i in ties:
        return [(x,3.15),(x,3.65)]
    if b!=x:
        return [(x,2.59),(b,2.80),(b,3.40),(x,3.61),(x,3.65)]
    if a!=x:
        return [(x,2.53),(a,2.87),(a,3.65)]
    return [(x,3.65)]
for i,n in enumerate(panel,1):
    j=40-i
    if (n==G and i not in ties and i not in (20,21,22)) or (n!=G and panel.count(n)>1):n+=f'_P{i}'
    a,b=(.30,1.00) if i%2 else (1.10,2.10)
    x=(i-20)*.30
    y=(a+b)*.5
    lands['P'][i]=(n,x,L-y,.28,b-a)
    lands['A'][j]=(n,x,y,.28,b-a)
    if i in (20,22):
        # Both panel grounds must stay grounded. Reuse A20/A18 only at the host.
        if i==20:lands['A'][20]=('ID1_OPEN',x,y,.28,b-a)
        if i==22:segments.append((G,(x,y),(x,2.67),.1))
        segments.append((G,(x,L-y),(x,L-2.67),.1))
        lengths[i]=None
        continue
    end=[(x,y)]+relief(i)
    if i in ties:vias.extend([(x,3.15,.40,.20),(x,L-3.15,.40,.20)])
    pts=end+[(a,L-b) for a,b in reversed(end)]
    lengths[i]=0.
    for u,v in zip(pts,pts[1:]):
        segments.append((n,u,v,.10))
        lengths[i]+=dist(u,v)
for y in [2.67,L-2.67]:
    for a,b in [(-.3,0),(0,.3),(.3,.6)]:
        segments.append((G,(a,y),(b,y),.1))
assert len(lands['A'])==len(lands['P'])==39
assert all(lands['A'][40-i][1]==lands['P'][i][1] for i in lands['P'])
