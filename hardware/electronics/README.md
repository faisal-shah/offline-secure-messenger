# P63 electronics

[KiCad carrier](design/) · [Flex project](flex/) · [Schematic](outputs/P63-schematic.pdf) · [Copper and placement layers](outputs/P63-layers.pdf) · [Mechanical registration](../mechanical/outputs/P63-board-and-fixtures.pdf) · [Bench checklist](outputs/bench-log.csv)

P63 uses a 49.80 × 49.80 × 1.00 mm carrier. The custom 12.40 × 12.00 mm display interconnect is a separate two-layer flex. Use KiCad 10 with its standard symbol, footprint and 3D libraries. Local libraries and models are beside their projects. Open `OSM.kicad_pro` to edit the schematic and board, and `P63-F1.kicad_pro` to edit the flex artwork.

**Hold fabrication.** Obtain the exact display documentation and a sample, a qualified pack drawing and load limits, a cold coupon for the module mounts and a process review for both PCB jobs. See the [acceptance criteria](outputs/bench-log.csv). Electrical checks establish design-file consistency. No supplier or lab acceptance is implied.

## Fabrication and assembly

| Job | Files and instructions |
|---|---|
| Carrier | [Gerbers and drills](outputs/OSM-P63-138-review.zip). Four layers, 1.00 mm, green, HASL pricing assumption. Review flatness and finish on J4 with the assembler. Confirm stack, cutouts, 1.04 mm rail, panel support, 0.20 mm plated holes and paste with the vendor. |
| Top assembly | Use [BOM](outputs/SMT/BOM.csv) and [CPL](outputs/SMT/CPL.csv) as a pair for 138 placements per carrier, 35 ordering codes. Confirm pin 1, rotations, component matching, inspection and [Economic eligibility](https://jlcpcb.com/capabilities/pcb-assembly-capabilities). |
| Display cable | [F1 Gerbers and drills](outputs/OSM-P63-F1-review.zip) and [pin map](outputs/F1-map.csv). Order a separate polyimide job. The two `pib_0.07_*` layers specify back-side tip stiffeners. Confirm registration, gold finish, stack, stops and bend radius. |
| Local work | [Coordinates](outputs/local.csv) use the virtual upper left of the carrier, rear view, Y down. The CPL uses KiCad coordinates. Install seven local PCB parts plus the actuator leads. The pack leads, two flex latches, housing, module programming and personal provisioning are separate work. |
| Motor | [Wire lands](outputs/M1-manual.csv). A [conditional manual quote](outputs/M1-quote/README.md) uses the same carrier. Use that pair only if the factory accepts a post-reflow wire operation. Never machine-place the actuator body on the wire pads. |

Use the prepared paste artwork. A generic unfiltered export adds 63 stencil windows for J1, U5, SW1 and SW2. The reviewed top stencil has **412 windows** and no backside stencil. The [release script](tools/release.py) checks positions, removes the local apertures and generates both fabrication archives. The [independent Gerber check](tools/copper.py) reconstructs copper and drills and compares them to the netlists and [contacts](outputs/contacts.csv).

| Check | Carrier | Flex |
|---|---:|---:|
| Land centers | 590 | 78 |
| Conductors including isolated contacts | 160 | 33 |
| Plated holes | 404 | 10 |
| Opens / shorts / islands | 0 / 0 / 0 | 0 / 0 / 0 |

[ERC](outputs/ERC.txt) · [Carrier DRC](outputs/DRC.txt) · [Flex DRC](outputs/F1-DRC.txt) · [Connectivity report](outputs/fab-report.json) · [Carrier contacts by net](outputs/fabrication.csv) · [Cable contacts by net](outputs/F1-network.csv)

## Parts to source

The [parts list](outputs/parts.csv) identifies all 152 references including the four sets of pads and two unpopulated resistors. Use the ordering codes in the factory BOM for the top SMT work. Confirm the exact part numbers and stock when quoting.

| Reference | Per device | Selection |
|---|---:|---|
| U1 | 1 | [Waveshare ESP32-P4-Core](https://www.waveshare.com/esp32-p4-core.htm), SKU 36097, 32 MB flash and 32 MB PSRAM. Use the Core without a radio. |
| U4 | 1 | [RF-BM-2340A1](https://www.lcsc.com/product-detail/C49256870.html), C49256870, integral antenna. Check [module drawing and pin options](https://www.rfstariot.com/uploadfile/downloads/RF-BM-2340A1%20RF-BM-2340A1I%20Hardware%20Datasheet%2020250123.pdf#page=16). |
| J1 | 1 | [Hirose FH26W-39S-0.3SHW(60)](https://www.lcsc.com/product-detail/C92280.html), C92280. Verify latch and contact face on the sample. |
| L1 | 1 | [Coilcraft XGL4015-152MEC](https://www.coilcraft.com/en-us/products/power/shielded-inductors/molded-inductor/xgl/xgl4015/xgl4015-152/), 1.5 µH, 1.50 mm maximum. Local paste and reflow before the modules. |
| U5 | 1 | [PCF8563TS/5,118](https://www.lcsc.com/product-detail/C27397.html), C27397, SYS-powered clock and alarm. |
| SW1, SW2 | 2 | [Alps Alpine SSSS811101](https://www.lcsc.com/product-detail/C109335.html), C109335. Power and lockdown. Check both detents and 1.50 mm motion. |
| U23 | 1 | [TI TS3USB221ARSER](https://www.lcsc.com/product-detail/C128396.html), C128396, USB 2.0 data switch. |
| M1 | 1 | [LD0825BC-0169F](https://jlcpcb.com/partdetail/C5632412), C5632412. Wire both floating terminals to the DRV2605L outputs. Bond to the back during final assembly. |
| Display | 1 | [Startek KD033XGOIN02](https://www.startek-lcd.com/product/2305-KD033XGOIN02-3.25-inch-768x1024-Oncell-Touch-with-LTPS-AMOLED-Display-Driver-IC-SD5207-High-Brightness-High-Contrast-with-MIPI-interface.html), 3.25″ on-cell AMOLED. Confirm the [drawing](https://entft.tft-tft.com/2026122316522495.pdf#page=6), firmware initialization commands and parcel delivery before purchasing. |
| J5 pack | 1 | Protected 1S, 4.20 V, 10 kΩ NTC, three leads. Maximum finished 48.50 × 17.00 × 3.00 mm. A [thin pack supplier](https://www.lipobattery.us/ultra-thin-lipo-battery/) is a quote lead only. No approved stock SKU. |
| J4 fixture | 4 probes per shared head | [Mill-Max 0955-0-15-20-71-14-11-0](https://www.mouser.com/ProductDetail/Mill-Max/0955-0-15-20-71-14-11-0), insulated head, strain relief and a 5 V USB data lead. |

See [mechanical assembly](../mechanical/README.md) for both jigs, installation order, cover, adhesives and handling.

## Physical controls

| Control | Function |
|---|---|
| SW3, button | Pulls GPIO3 low. Wakes the device. Firmware assigns its other actions. |
| SW1, power | Off grounds the enable pin of regulator U3. The 3.3 V rail and everything on it lose power. The charger path and the clock stay powered. |
| SW2, lockdown | One contact supplies both outside links. Lockdown removes radio power and disconnects USB data. |

```mermaid
flowchart LR
    R3[3V3 rail] --> R31[R31 22 Ω] --> SW2[SW2 lockdown]
    SW2 -->|LINK_3V3| U16[U16 load switch]
    SW2 -->|LINK_3V3| U23[U23 USB data switch]
    SW2 -.->|lockdown| R32[R32 100 Ω to ground]
    G11[GPIO11] -->|high: radio on| U16
    G9[GPIO9] -->|low: USB on| U23
    U16 --> U4[U4 radio]
    J4[J4 D+ and D−] <--> U23 <--> U1[U1 USB]
    SW2 -->|R76 1 MΩ| G53[GPIO53 reads position]
```

- **Lockdown.** SW2 feeds the radio supply switch U16 and the supply pin of U23, a [TS3USB221A](https://www.ti.com/lit/ds/symlink/ts3usb221a.pdf). In lockdown it disconnects both from 3V3 and discharges them through R32. An unpowered U23 isolates D+ and D−. The data sheet limits leakage through the open switch to 2 µA with no supply. GPIO9 and GPIO11 drive logic inputs that cannot power either part. An open SW2 contact has the same effect as lockdown.
- **Firmware lock.** Drive GPIO11 low to cut radio power and GPIO9 high to open the USB data lines. The two are independent, so USB can run with the radio off. R61 and R75 hold both links off at reset and whenever the GPIOs are not driven. Hold GPIO9 and GPIO11 during sleep if a link must stay on.
- **Position sense.** GPIO53 reads high in normal use and low in lockdown. R76 limits the current a driven GPIO53 can push into the unpowered supply to about 3 µA. Use the reading for display only. The hardware does not depend on it.
- **Charging in lockdown.** VBUS goes straight from J4 to U2. With the data lines open no host can grant a higher current, so keep EN1 and EN2 low for the 100 mA input limit.
- **Power off.** SW1 grounds U3 enable. The [TPS63021](https://www.ti.com/lit/ds/symlink/tps63021.pdf) disconnects its load in shutdown, which removes power from U1, U4, U6, the display, touch, haptics and U23. Two things stay powered. The first is the charger path: U2, the SYS node with its capacitors, the input of U3 in shutdown, the protection circuit in the pack and, with USB connected, the charge LED D3. The second is the clock U5, which runs from SYS so that TOTP codes stay correct. It holds no secrets and draws at most 0.55 µA at 25 °C ([PCF8563 data sheet](https://www.nxp.com/docs/en/data-sheet/PCF8563.pdf)). Its SDA, SCL and INT pins are open drain or inputs rated to 6.5 V, so U5 cannot power the 3V3 rail through them. U5 loses the time only when the pack is empty or disconnected without USB. Its VL flag reports this at the next start.
- **Why SW1 controls the enable pin.** [BQ24072](https://www.ti.com/lit/ds/symlink/bq24072.pdf) U2 supplies SYS from VBUS as well as from the battery. A switch in the battery wire would leave the device running while USB power is connected and would stop charging while off. A full white screen draws about 619 mA, twice the switch's 0.3 A rating.

| Condition | 3V3 | LINK_3V3 | Radio power | USB data | Charging |
|---|---|---|---|---|---|
| Normal, GPIO11 high, GPIO9 low | On | On | On | Connected | Available |
| Reset or GPIOs not driven | On | On | Off | Open | Available |
| Locked by firmware, GPIO11 low, GPIO9 high | On | On | Off | Open | Available |
| Lockdown, any GPIO state | On | Off | Off | Open | Available |
| Power off | Off | Off | Off | Open | Available |


## Power, wake and service

- U2 is a BQ24072 power path. J5.1 is BAT, J5.2 is GND and J5.3 is TS. Preserve the pack NTC and protection. R24 sets ILIM. The charge setting is about 111 mA nominal, 123.1 mA calculated high. Qualify the pack for at least 124 mA charge acceptance under allowed conditions and the measured pulse envelope. The time limit is about 6.27 h. Start on a current-limited simulator with no cell or panel.
- USB starts at the 100 mA selection with both EN inputs low. GPIO32 drives EN1 and GPIO33 drives EN2. Follow the [BQ24072 function table](https://www.ti.com/lit/ds/symlink/bq24072.pdf) for both bits. EN2 alone selects ILIM. Enable a higher input limit only after the host allows it. J4 is a **5 V sink and USB full-speed device**. It cannot source VBUS. U23 keeps the USB data lines open until firmware drives GPIO9 low, so a blank board is programmed through UART0 on J2. The planned button recovery mode, described in section 5.8 of the repository's security roadmap, turns USB data on without opening the case. Verify both before closing.
- The [load cases](outputs/load-cases.csv) are estimates. At SYS 3.7 V the low-luminance and white-screen examples draw about 190 mA and 619 mA. The coincident high-load example reaches 1.86 A at SYS 3.0 V. A notional 120 mAh is used only for runtime arithmetic. Check startup, impedance, voltage sag, transient duration, protection cutoff and temperatures. Restrict the load or revise hardware if tests exceed limits.
- D2 indicates awake state and D3 indicates active charging. A dark LED alone cannot prove a full pack. GPIO23 enables the BAT/11 divider for GPIO20. Allow at least 5 ms to settle, calibrate and measure gate-off leakage. Terminal voltage alone does not establish presence or precise charge percentage.
- GPIO29 enables U10, U14 and U15 together. U6 has a separate I²C pair on GPIO30/31. Power, pull-ups and enable follow the security rail. U5, U7 and touch share GPIO21/22 with pull-ups on the touch domain. Check their bus power before accessing the RTC. Keep GPIO8 low until the haptic driver is needed.
- U6 is an [SE050E2](https://www.nxp.com/docs/en/application-note/AN12436.pdf) running IoT applet 7.2. Run its bus at 1 MHz or below, because clock stretching is off. Create the Curve25519 curve once with `CreateECCurve` before using it, and pass peer public keys as transient objects to avoid a flash write per operation. See [NXP's migration note](https://www.nxp.com/docs/en/application-note/AN13014.pdf). Replace the published default SCP03 keys with unique keys on every unit and make Platform SCP mandatory.
- Wake inputs are GPIO2 touch, GPIO3 button SW3, GPIO4 RTC, GPIO5 radio and GPIO10 valid external input. For button sleep remove bias, OLED and unnecessary loads. For gesture sleep retain TP_RUN on GPIO12 and the required touch reset level on GPIO13. Verify polarity, held wake requests, reset behavior, rail isolation and current on real hardware.
- GPIO11 controls the radio supply switch U16. SW2 feeds U16, so lockdown removes radio power whatever GPIO11 does. Host TX GPIO6 reaches U4 DIO20. Host RX GPIO7 receives DIO4 at U4.23. Reserve DIO4 for TX and use the internal LF clock. Confirm radio wake through Q4, packet-rate limits, supply droop and RF with the display installed.
- J2 pads 1–6 are 3V3 reference, UART RX, UART TX, GND, EN and BOOT. J6 pads 1–5 are radio voltage reference, SWDIO, SWCLK, GND and reset. Use references for sensing. Avoid back-powering either domain. Keep UART straps free of external drive during reset. [Full pad map](outputs/pinout.csv) · [Core assignments](outputs/core-pins.csv).

## Display bring-up

F1-B has a 0.13 mm web with two 3.65 mm long, 0.20 mm finished ends at 0.30 mm pitch. Both contact faces point toward the glass. The free 5.10 mm follows two opposite arcs at R3.348 across a 1.85 mm rise. Validate the neutral axis, rear electronics and insertion stops with a sample.

1. Confirm P11 is clock negative. The panel drawing and pin table conflict. Confirm P28, SWIRE direction, touch interface voltages, lane timing and initialization with the panel supplier. F1-B expects 3.3 V touch I/O with R65, R66 and R67 fitted. R73 feeds the positive panel rail. Leave R70 and R74 open.
2. Set Core bank VO4 to 1.8 V. With pull-ups for identification, GPIO45 reads 0 and GPIO46 reads 1. A18 is grounded, A20 is open, and P20 and P22 stay grounded. Reject other IDs with bias disabled. A standard straight cable does not implement those straps.
3. On dummy loads verify VDDIO, VCI, AVDD, ELVDD, ELVSS, reset, enable and CTRL during startup, normal operation, brownout and shutdown. The design requires [TPS65632](https://www.ti.com/lit/ds/symlink/tps65632.pdf) CTRL code 27 for −2.8 V. The default output is outside the intended operating range. Verify the entire trajectory against panel limits, including the 30 mA AVDD limit. Resolve unsafe transients before connecting the glass.
4. Check DSI eye margin, both polarities, TE, typing latency, low-power wake and USB recovery. The [route estimates](outputs/route-lengths.csv) give up to 0.166 mm DSI pair mismatch. The full-speed USB pair differs by 3.21 mm. [Straight-section estimates](outputs/impedance.csv) are about 100 Ω differential on the main DSI section, 151 Ω at the neck and 111 Ω where the USB pair leaves U23. The USB copper is about 10 mm long and carries full speed only. These are local calculations. Obtain the actual stack and measure the transitions.

## Planning cost for two devices

| Group | USD |
|---|---:|
| JLCPCB including domestic freight and conditional motor work | 161.05 |
| Local electronics and stated delivery | 55.54 |
| Two displays and one custom flex lot | 142.00 |
| Two protected packs and delivery | 62.00 |
| Window, insulation and bonding | 24.00 |
| USB cables and four probes for one head | 15.12 |
| **Total estimate** | **459.71** |

The [cost lines](outputs/pair-cost.csv) and [35-code table](outputs/SMT/cost.csv) use prototype allowances. The 20 Basic and 3 Promotional codes carry zero feeder cost under the assumed Economic terms. The 12 Extended codes contribute $36.84. They provide secure key storage, the USB data switch, regulation, OLED bias, haptics, charging, isolated power domains, translation and shielded inductors. Check [current terms](https://jlcpcb.com/help/article/pcb-assembly-price), stock, minimums, inspection and rotations before accepting a quote. Replace the $9.09 manual motor allowance with actual parts and delivery if doing that operation locally. Printing, fixture stock, labor, some shipping, tax, duty and rework are outside the estimate.
