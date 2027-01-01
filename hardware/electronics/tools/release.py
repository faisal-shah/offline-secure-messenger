"""Publish the P63 four-layer fabrication set from an already routed board.

Run in hardware/electronics with KiCad 10. Intermediate plots are staged in build. This script
replaces the outputs. No board edits or supplier requests.
"""

import csv
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
from zipfile import ZipFile, ZIP_DEFLATED

from circuit import read, p
import re

CLI = os.environ.get("KICAD_CLI", "kicad-cli")
SCH = Path("design/OSM.kicad_sch")
PCB = Path("design/OSM.kicad_pcb")
ZIP = "OSM-P63-134-review.zip"
LAYERS = "F.Cu,In1.Cu,In2.Cu,B.Cu,F.Mask,B.Mask,F.Silkscreen,B.Silkscreen,F.Paste,Edge.Cuts"
BOM = Path("SMT/BOM.csv")
CPL = Path("SMT/CPL.csv")


def run(*args):
    cmd=[CLI,*args]
    log=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding="utf-8")
    if log.returncode:
        print(log.stdout);log.check_returncode()


def compare_pins(netfile):
    # Check the serialized schematic, including non-fitted components and NCs.
    expected = {(ref, pin): n for ref, c in p.items() for pin, n in c["pins"].items()}
    measured = {}
    for net in ET.parse(netfile).findall("./nets/net"):
        name = net.get("name").removeprefix("/")
        for node in net.findall("node"):
            key = node.get("ref"), node.get("pin")
            assert key not in measured, key
            measured[key] = "-" if name.startswith("unconnected-") else name
    assert measured == expected, measured.items() ^ expected.items()
    print(f"Checked {len(measured)} symbol pins against pinout.csv")


HAND={'U1','J1','L1','U4','U5','SW1','SW2','M1'}
SKIP={'J1','U5','SW1','SW2'}

def check_assembly(out, position_file):
    """Reconcile each fitted reference, including the locally installed parts."""
    positions = read(position_file)
    pos = {row["Ref"]: row for row in positions}
    assert len(pos) == len(positions) == 139
    assert set(pos) == {ref for ref,c in p.items() if c["c"]}
    assert HAND == {ref for ref,c in p.items() if c["op"] == "Local"}
    top = set(pos) - HAND
    parts = {r["Ref"]:r for r in read(out/"parts.csv")}
    for ref, row in pos.items():
        part = p[ref]
        assert (abs(float(row["PosX"]) - 100 - part["x"]) < 1.e-4
                and abs(float(row["PosY"]) + 70 + part["y"]) < 1.e-4
                and float(row["Rot"]) % 360 == part["a"] % 360
                and row["Side"] == "top" and row["Val"] == part["value"]
                and row["Package"] == part["fp"].split(":")[1]), ref
    bom = read(out / BOM)
    cpl = read(out / CPL)
    assert len(bom) == 33 and len(cpl) == len(top) == 134
    assert set(r["Designator"] for r in cpl) == top
    marked = set()
    for row in bom:
        group = row["Designator"].split(",")
        for ref in group:
            assert ref not in marked and parts[ref]["LCSC"] == row["LCSC Part #"]
            assert pos[ref]["Package"] == row["Footprint"] or any(
                pos[r]["Package"] == row["Footprint"] for r in group)
            marked.add(ref)
    assert marked == top
    for row in cpl:
        ref = row["Designator"]
        assert row["Layer"] == "Top" and all(float(row[c])==float(pos[ref][n])
            for c,n in [("Mid X","PosX"),("Mid Y","PosY")])
        assert float(row["Rotation"]) == float(pos[ref]["Rot"]) % 360
    assert set(r["Reference"] for r in read(out/"local.csv")) == HAND
    print("134 top placements, 33 order codes, eight local assembly operations including M1")


def package(out,temp,db,layers,archive,flex=False):
    label='F1' if flex else 'main'
    fab=temp/label
    fab.mkdir()
    run('pcb','drc','--exit-code-violations','--all-track-errors','--refill-zones',
        *([] if flex else ['--schematic-parity']),'-o',out/('F1-DRC.txt' if flex else 'DRC.txt'),db)
    run('pcb','export','ipcd356','-o',out/('F1.d356' if flex else 'OSM.d356'),db)
    run('pcb','export','gerbers','--check-zones','-l',layers,'-o',str(fab)+'/',db)
    run('pcb','export','drill','--excellon-separate-th','-o',str(fab)+'/',db)
    if not flex:
        # Omit local solder operations only. U1, U4, L1, J4 and M1 are already paste-free.
        file=fab/'OSM-F_Paste.gtp'
        keep=[]
        ref=''
        count=dict.fromkeys(SKIP,0)
        for row in file.read_bytes().splitlines(keepends=True):
            text=row.strip().decode()
            if text=='%TD*%':ref=''
            if text.startswith('%TO.C,'):ref=text[6:-2]
            if ref in HAND and text.startswith('X'):
                assert ref in SKIP and re.fullmatch(r'X-?\d+Y-?\d+D03\*',text)
                count[ref]+=1
            else:keep.append(row)
        assert count==dict(J1=41,SW1=7,SW2=7,U5=8),count
        (Path('build')/'paste-original.gtp').write_bytes(file.read_bytes())
        file.write_bytes(b''.join(keep))
    with ZipFile(out/archive,'w',ZIP_DEFLATED) as z:
        for f in sorted(fab.iterdir()):
            n=f.name
            if f.suffix=='.gbrjob':continue
            if flex:
                if 'User_1' in f.name:n='pib_0.07_A200.gbr'
                elif 'User_2' in f.name:n='pib_0.07_P200.gbr'
            z.write(f,n)
    with ZipFile(out/archive) as z:print(z.namelist())
def connector(out):
    from jumper import lands, lengths
    for row in read(out/'F1-map.csv'):
        i = int(row['Panel'])
        j = 40-i
        if i in (20,22):
            assert lands['P'][i][0] == 'GND'
            assert lands['A'][j][0] == ('GND' if i == 22 else 'ID1_OPEN')
        else:
            assert lands['P'][i][0] == lands['A'][j][0] == row['Conductor in F1']
            assert round(lengths[i], 5) == float(row['A to P land centres mm'])


def main():
    Path("build").mkdir(exist_ok=True)
    out=Path('outputs');out.mkdir(exist_ok=True)
    with TemporaryDirectory(dir='build',prefix='export-') as z:
        s=Path(z)
        run('sch','erc','--exit-code-violations','-o',out/'ERC.txt',SCH)
        run('sch','export','netlist','--format','kicadxml','-o',s/'schematic.xml',SCH)
        compare_pins(s/'schematic.xml')
        run('pcb','export','pdf','-l','F.Cu,In1.Cu,In2.Cu,B.Cu,F.Fab,B.Fab','--mode-multipage','--common-layers','Edge.Cuts','-o',out/'P63-layers.pdf',PCB)
        run('sch','export','pdf','-o',out/'P63-schematic.pdf',SCH)
        package(out,s,PCB,LAYERS,ZIP)
        package(out,s,'flex/P63-F1.kicad_pcb','F.Cu,B.Cu,F.Mask,Edge.Cuts,User.1,User.2','OSM-P63-F1-review.zip',True)
        run('pcb','export','pos','--format','csv','--units','mm','--exclude-dnp','--side','both','-o',s/'pos.csv',PCB)
        check_assembly(out,s/'pos.csv')
        connector(out)
if __name__=='__main__':main()
