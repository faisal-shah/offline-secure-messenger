# Offline Secure Messenger · P63 hardware

P63 is a **54.10 × 74.50 × 6.30 mm** pocket messenger with a 3.25″ touch AMOLED. An ESP32-P4 Core runs the application, a CC2340R5 module handles Bluetooth LE, and an SE050E2 has a dedicated I²C bus. It has three physical controls:

- **Wake button (SW3).** Wakes the device. Firmware assigns its other actions.
- **Power switch (SW1).** Turns off the main regulator. Only the battery charger and the clock stay powered.
- **Lockdown switch (SW2).** Removes power from the Bluetooth radio and disconnects the USB data lines in one movement. Firmware cannot override it. Local use and charging continue.

<p align="center">
  <img src="mechanical/preview/P63front.webp" height="310" alt="Front with illustrative keyboard">
  <img src="mechanical/preview/P63inside.webp" height="310" alt="Exploded P63 showing the ribbed back, battery, populated board, frame and display">
  <img src="mechanical/preview/P63back.webp" height="310" alt="Rear with probe contacts, wake key and indicator windows">
</p>

**Engineering prototype.** Start with the unpowered fit kit. The design has passed the documented software checks. Panel compatibility, a protected pack, manufacturing acceptance, power sequencing and physical fit still require samples. Keep fabrication on hold until the [acceptance checklist](electronics/outputs/bench-log.csv) is satisfied. The application screenshot is illustrative. The firmware in this repository targets an ESP32-S3 development board and needs a P63 port.

## Start here

Open [index.html](index.html) locally after downloading or cloning the repository. GitHub's file view shows the HTML source. The offline review includes a component finder, pin maps, fixture shim and probe travel calculators, finite-element maps and a two-unit cost breakdown. The [3D viewer](mechanical/outputs/OSM-P63.html) has an explosion slider, part search and isolation. Both HTML files work without a server.

| Task | Files |
|---|---|
| Rehearse assembly | [Five-piece 3MF](mechanical/practice/P63-dry.3mf) · [Inert STEP](mechanical/practice/P63-fit.step) · [Print and cut kit](mechanical/outputs/P63-print-and-cut.zip) |
| Assemble the device | [Instructions](mechanical/README.md) · [Case drawings](mechanical/outputs/Case-drawings.pdf) · [Board, flex and jig drawings](mechanical/outputs/P63-board-and-fixtures.pdf) |
| Edit the mechanics | [Full colored STEP in ZIP](mechanical/outputs/OSM-P63-STEP.zip) · [Parametric CAD](mechanical/tools/) · [Case STEP, STL and DXF](mechanical/case/) · [Jigs](mechanical/workholding/) |
| Review the electronics | [Circuit and sourcing guide](electronics/README.md) · [Schematic PDF](electronics/outputs/P63-schematic.pdf) · [Board layers](electronics/outputs/P63-layers.pdf) · [P4 pinout](electronics/outputs/core-pins.csv) |
| Edit in KiCad 10 | [Carrier project](electronics/design/OSM.kicad_pro) · [Schematic](electronics/design/OSM.kicad_sch) · [Routed PCB](electronics/design/OSM.kicad_pcb) · [Custom F1-B flex](electronics/flex/P63-F1.kicad_pro) |
| Review manufacturing | [Rigid Gerbers](electronics/outputs/OSM-P63-138-review.zip) · [F1 Gerbers](electronics/outputs/OSM-P63-F1-review.zip) · [Top BOM](electronics/outputs/SMT/BOM.csv) · [CPL](electronics/outputs/SMT/CPL.csv) · [Local operations](electronics/outputs/local.csv) |
| Check deflection | [FEM methods and data](analysis/README.md) · [Bench log](mechanical/outputs/bench.csv) · [Results at 1 N](analysis/results/nominal.csv) |
| Verify and rebuild | [Toolchain and commands](tools/README.md) · [Offline verifier](tools/verify.py) |

## Build scope

The carrier is a four-layer 49.80 × 49.80 × 1.00 mm board with 138 top-side SMT placements. Seven board parts and one wired haptic actuator need local operations unless the assembler accepts the actuator leads separately. F1-B is a second, custom polyimide fabrication job. Power and USB device data use a removable keyed four-probe head. The battery is a protected, three-lead 1S pack. Its 48.50 × 17.00 × 3.00 mm envelope includes protection, insulation and growth.

The [two-device planning estimate](electronics/outputs/pair-cost.csv) is **$459.71** with one shared probe head and a conditional allowance for the actuator. The estimate excludes printing, jig stock, labor, tax, import charges, some freight and any respin. Supplier acceptance and pricing are unconfirmed.

The entire design lives under `hardware/`. Open both KiCad projects with their adjacent libraries in place. The STEP archive uses ordinary ZIP compression and contains the complete assembly. No external design repository, Git LFS, submodule checkout or firmware build is needed for hardware review.
