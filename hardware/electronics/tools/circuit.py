"""P63 acceptance limits for symbol pins, mounting positions and the display flex."""
from pathlib import Path
import csv

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'


def read(f):
    with f.open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


G = 'GND'
p = {}
for row in read(OUT / 'parts.csv'):
    ref = row['Ref']
    assert ref not in p
    p[ref] = dict(value=row['Value'], c=row['LCSC'], fp=row['Library'],
                  pins={}, names={}, op=row['Operation'], note=row['Note'])
for row in read(OUT / 'pinout.csv'):
    item = p[row['Ref']]
    pin = row['Pin']
    assert pin not in item['pins']
    item['pins'][pin] = row['Net']
    item['names'][pin] = row['Function']
for line in Path(__file__).with_name('locations.txt').read_text().splitlines():
    if line.strip():
        ref, x, y, a = line.split()
        assert 'x' not in p[ref]
        p[ref].update(x=float(x), y=float(y), a=int(a))
assert len(p) == 152 and all('x' in item and item['pins'] for item in p.values())

panel = []
for i, row in enumerate(read(OUT / 'F1-map.csv'), 1):
    assert int(row['Panel']) == i and int(row['J1']) == 40-i
    assert p['J1']['pins'][str(40-i)] == row['host_net']
    panel.append(G if i in (20, 22) else row['host_net'])
assert len(panel) == 39
mate = list(range(39, 0, -1))
