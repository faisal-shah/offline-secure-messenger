# P63 · Fit and assembly

[Case drawings, A4](outputs/Case-drawings.pdf) · [Board, flex and fixtures, A3](outputs/P63-board-and-fixtures.pdf) · [Five-piece rehearsal](practice/P63-dry.3mf) · [Working print](case/P63-working-parts.3mf)

Overall dimensions are **54.10 × 74.50 × 6.30 mm**. The drawings and STEP assemblies use mm. In rear view the switches are at the top. The carrier's virtual upper-left corner is the origin. X increases right, drawing Y increases down and CAD Y increases up. Add (2.15, 4.20) to a rear-view board coordinate to measure from the case. Mirror the pattern when looking into the lid or probe head. Z is measured rearward from the outer surface of the window. Jigs A and B have their own datum at the plate underside.

## First print

1. Load [P63-dry.3mf](practice/P63-dry.3mf) at 100% in mm. The five separate objects occupy less than 180 × 180 mm before brims. Individual STLs are in [practice](practice/). The [inert STEP](practice/P63-fit.step) shows them assembled. A includes cover, display, ledge and tape. B has fixed paddles. C preserves critical seating planes, module outlines, notches and the radio nose. D includes the pack tape. E includes the motor. Internal solid fill is simplified. No live cell, board, screen or leads are needed.
2. Use PETG with a fine nozzle such as 0.25 mm and fine layers, or tough SLA/DLP resin such as [Tough 2000 V2](https://formlabs.com/products/tough-2000-resin/). Check slicer previews, thin walls, controller openings, tabs and bridges. For filament print the rear lid exterior down. For resin support away from bond faces and post-cure completely. Cool before measuring flatness, finished heights and hole sizes.
3. Print A4 page 3 at actual size. Measure both 50 mm bars. Place A face down, add B and introduce C from the rear with the radio toward the switches. Place D temporarily on E and lower together. Check insertion, motor relief, ribs, edges and support contact. Inspect for rubbing or preload.
4. For the working case use [P63-working-parts.3mf](case/P63-working-parts.3mf). It includes a frame, ledge, stepped lid, two slider forks and one key disk. Individual files in [case](case/) use bed-ready orientations for STL and installed coordinates for STEP. Print the [J4 head blank](case/J4-Blank.stl) separately. A machined unfilled polycarbonate frame is practical after reviewing tool radii, clamping, ears and clearances with the shop.

## What to cut

Cut only the `CUT` layer of the mm DXFs. `WINDOW_MARK_ONLY` marks the transparent region of the black mask. Leave that region intact. Make a sample adhesive joint before cutting the set.

| Pattern | Material and use |
|---|---|
| [11 Window](case/11-Window-mm.dxf) | 53.90 × 74.30, R2.60. Hard-coated clear PC, 0.40 budget. [Tekra Marnot XL](https://www.tekra.com/products/films/hardcoat-polyester-polycarbonate-films/hardcoated-polycarbonate/marnot-xl-hardcoated-clear-polycarbonate) lists 0.375 mm. Recheck touch, optics, polarization and the 0.025 mm difference. |
| [13 Optical adhesive](case/13-OCA-mm.dxf) | 0.05 optically clear film, e.g. [3M 8146-2](https://www.tekra.com/products/adhesives/3m-adhesive-transfer-tapes/3m-optically-clear-adhesive-8146-2). Confirm the panel supplier permits bonding. |
| [13 Perimeter](case/13-Perimeter-mm.dxf) | Cut twice. 0.05 on the cover side and 0.10 on the load-frame side. Candidate tapes are [tesa 61305](https://www.tesa.com/en/industry/tesa-61305.html) and [61365](https://www.tesa.com/en/industry/tesa-61365.html). |
| [37 Ledge](case/37-Ledge-mm.dxf) | 1.25 flat, nonconductive ring. The working plate also includes a printable ledge. Fit one. |
| [38 Rear tape](case/38-Rear-mm.dxf) | 0.10. Retain the center strip and clear both slider tracks. |
| [41 Seats](case/41-Foot-disks-mm.dxf) and [55 posts](case/55-Post-disks-mm.dxf) | Nine 0.10 adhesive disks on B supports and three calibrated 0.10 compliant films on the rear posts. Verify transfer with witness film. |

The ledge supports a 0.70 wide tape ring with nominal lateral margin of 0.15 per side and 1.00 minimum overlap. Protect the exposed cover edge. There is no water seal or drop rating. A 0.95 ±0.15 OLED leaves 0.40 nominal behind the panel body before the web. Measure the factory tail and rear components separately.

## Module heights and probe head

Use [the jig positions](outputs/P63-fixtures.csv) and [contact coordinates](outputs/P63-pads.csv). The STEP jigs include separate 0.30 nominal shims. Their STL counterparts omit the shims. Printed fixtures are for unheated trials. Use an insulated, flat, heat-resistant fixture for soldering.

1. After factory inspection, fit L1 with controlled local paste and heat. Its lands are underneath. Respect the temperature limits of J1, U5 and the switches. Fit these, then the modules, with all support areas clear. Verify pin 1 from the plots and device drawings.
2. [A · Core](workholding/A-Core.step) uses the populated F face down, mirrored in X. Tips are at 5.00, support at 3.30 plus shim. The Core top is 1.40 above F in the device, with a nominal flange clearance of 0.05. Check actual shield dimensions, board finish, contact flatness and the narrow rail.
3. [B · Radio](workholding/B-Radio.step) has B face down. Tips are at 5.00, pedestal at 4.80 plus shim. Target a radio base 0.10 above B. Both shield tops reach Z5.10. Center the radio and verify corner relief before soldering. Support short tinned links. Leave the antenna and unused pins isolated. Use the internal LF oscillator. Check RF in the closed housing.
4. For each jig add measured recess minus nominal recess to the nominal shim, then correct for actual parts. A's nominal recess is 1.70 and B's is 0.20. Check opposite corners with a gauge, tack, remeasure, complete joints and inspect after cooling. See the shim calculator in the offline review.
5. J4 uses four [Mill-Max 0955-0-15-20-71-14-11-0](https://www.mill-max.com/products/datasheet/pins/0955-0-15-20-71-14-11-0) probes. All pads are 2.60 inside the lid. Set free projections from the mating face to 3.45 for GND, 3.30 for D+/D− and 3.15 for VBUS. Verify [free](case/P63-J4-Free.step) and [seated](case/P63-J4-Seated.step) positions. Target ±0.04 on projection and ≤0.20 total radial offset. Register the two 1.80 pilots, gauge the bores and pot from the rear. Keep plungers clear. Add a clamp and strain relief. Use a short, twisted USB data pair and a 5 V upstream lead.
6. Attach and detach the head **unpowered**. Check polarity, ground-first and ground-last, VBUS isolation, reversal, tilt, contact force and bounce with a meter. The pilots alone cannot prevent every skewed contact. Test with a current-limited supply before connecting a host.

## Closing the device

- Test the powered board on a current-limited simulator outside the case. Confirm the panel voltages and the F1-B cable on dummies first. Use the exact [panel drawing](https://entft.tft-tft.com/2026122316522495.pdf#page=6). Both F1 ends face the glass. Verify both latch closures with the panel held free of bending force.
- Align the display using the mask opening and active area. Bond the window to the ledge and the ledge to the frame on a flat fixture. Keep pressure off the OLED. Install both forks from the rear. Lower the carrier onto the nine seats while engaging both stems. Watch the folded tail and cable continuously. Confirm 1.50 slider travel in both directions.
- Attach the 3.10 diameter rear key to SW3 with a 0.05 adhesive dot, 1.70 diameter. Verify free return in the 4.30 opening. Use clear light pipes at D2 and D3. The rear has two 1.24 holes and 1.10 nominal inserts.
- Bond M1 to the lid at (8.30, 22.50) with 0.15 adhesive and a 0.30 compliant pad on the other side. Allow 8.40 diameter by 2.65 body with boot relief. Check the two floating leads, red to M1.1 and blue to M1.2. Keep them clear of the rib and moving parts. Calibrate haptics after installation.
- Only use a qualified protected pack that fits the 48.50 × 17.00 × 3.00 **maximum** including sensor, protection, insulation, tolerances and growth. Attach to the lid with 0.10 tape. Check J5 polarity and sensor before soldering. The modeled lead paths are illustrative. Never squeeze a cell to close the case.
- Seat the lid and pack as a unit. Check the three posts, F1 relief, switches, charge indication, awake light, touch response and temperature before applying perimeter pressure. The highest ICs have 0.20 nominal clearance. Use the [inert bench sheet](outputs/bench.csv) to check flex before installing real components. Stop at any interference, lasting deformation or unexpected heat.
