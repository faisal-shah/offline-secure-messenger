# P63 lid and carrier deflection

[Interactive maps](../index.html#fem) · [Static plots on pages 4–5](../mechanical/outputs/Case-drawings.pdf#page=4) · [24 nodal datasets](results/maps.zip) · [55 Elmer input sets](results/inputs.zip) · [Measurement sheet](../mechanical/outputs/bench.csv)

This is a small-deflection study of the printed P63 back and the PCB on its ledges. Loads act inward. The rear-view coordinate system has its origin at the carrier's virtual upper left. Dimensions are mm. The case origin is 2.15 left and 4.20 above that point.

## Where to measure

A 1 N load is distributed over the actual meshed material within a 12 mm diameter patch, or 10 mm at the USB port. A pressure patch around a hole loads the surrounding lid. Resist the temptation to press a live cell, a glass panel or the switch. Support the rim, start with inert parts at 0.25 N and record displacement at the same coordinates at 0.50 and 1.00 N. Compare the field at the indicator tip. The peak can be some distance from the patch center.

| Patch | Center X, Y | Peak back | Peak PCB | Closest to contact | Nominal gap consumed |
|---|---|---:|---:|---|---:|
| Center | 24.90, 33.05 | 87 µm | 51 µm | U10 | 42% |
| Key surround | 18.12, 9.20 | 117 µm | 30 µm | SW3 | 47% |
| Core | 32.40, 14.60 | 153 µm | 38 µm | U18 | 40% |
| Flex bay | 25.00, 43.60 | 115 µm | 33 µm | U10 | 41% |
| Cell area | 25.00, 58.30 | 144 µm | 12 µm | Cell | 35% |
| USB pads | 46.20, 24.27 | 79 µm | 17 µm | J4 | 25% |

The clearance check compares local back motion with the nominal component envelope without taking credit for PCB motion. Stop at first unintended contact, rubbing or permanent set. A bench trial must account for actual bow, tape compression and support contact. See [all six cases](results/nominal.csv), [support sensitivity](results/sensitivity.csv) and [mesh convergence](results/convergence.csv).

## Method

[Elmer Smitc](https://github.com/ElmerCSC/elmerfem/blob/devel/fem/src/modules/Smitc.F90) solves static Reissner–Mindlin plates with Gmsh triangles in N and mm. Transverse motion is the first displacement component. Back thickness is 0.80 with 1.95 and 0.95 local rib additions. The print model uses 1.7 GPa and Poisson ratio 0.35. The carrier is a 1.00 plate at 18 GPa and 0.20. Each is isotropic. The modules do not bridge the cutouts in the model. See the [PETG material reference](https://storage.googleapis.com/prusa3d-content-prod-14e8-wordpress-prusament-prod/2023/10/9f8d2165-tds_prusament-petg_n_en.pdf) and [Tough 2000 V2](https://formlabs.com/products/tough-2000-resin/). Print orientation and cure can change stiffness.

The rim lies at the approximate adhesive centerline. It can rotate in the nominal case. The fixed-boundary check suppresses rotation. Nine spring areas carry the PCB, with lower multipliers on compliant ledges. Three unilateral contacts at A, B and C transmit compression only. Nominal support and film constants start at 40 N/mm. Sensitivity cases vary springs, rim fixity, engagement and clearance. With all three tips 0.10 short the predicted center response is about 160 µm.

For each plate, three unit contact loads produce a compliance matrix by averaging displacement over the contact disks. The code tests every contact subset. It solves `(C_lid + C_board + I/k) q = F d − gap` on active contacts, rejecting tension or penetration on open ones. It superposes the resulting reactions on the free-lid response. The six nominal pressure cases use zero initial gap. Only in this linear regime should the maps be scaled by load.

The 55 solves include six square reference checks, 15 board support solutions, 28 ribbed back solutions, four idealized front plate bounds and two auxiliary board loads. The front bounds use two ideal 0.30 mm glass layers, either sliding or fully coupled. They bound an assumed glass stack only and do not establish the strength of the real OLED/PC laminate. The actuator and connector loads are isolated patch cases.

The 40 mm uniformly loaded square checks use coefficients 0.00406235 and 0.0012653 with `D = E t³ / (12 (1 − ν²))`. The largest reference difference was 0.59%. The medium and fine mesh peak predictions differed by less than 0.2 µm for both center and flex loading. Elmer's generic dictionary may warn about the Spring keyword. Smitc reads it. The run checks include both rim reaction and integrated foundation forces.

## Files and limitations

- [Solver cases](results/cases.csv), [individual results](results/runs.json) and [coupled results](results/coupled.json) preserve the assumptions, mesh statistics, reactions, approach and gaps. The [source](tools/) contains the geometry, material and physical group assignments, solver calls and postprocessing.
- Extract the input ZIP to run a single case. From a copied case directory use `ElmerGrid 14 2 plate.msh -autoclean` and then `ElmerSolver case.sif`. The [rebuild procedure](../tools/README.md) reproduces the batch and coupled cases.
- The map ZIP contains matched CSV and VTU files. In ParaView use `inward_mm` and Warp By Vector with `motion_mm`. A factor of one represents actual simulated displacement. The `-pcb` field uses the reaction forces and `-free` shows the same lid with all posts disengaged.
- These calculations omit plastic deformation, adhesive peel, oscillation, impact, glass fracture, layer anisotropy, creep, heat, charging loads and battery swelling. They support a fit trial. They do not establish a load rating.
