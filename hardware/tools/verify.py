"""Verify a P63 download offline with Python 3.11+. No CAD installation required."""
import csv
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
E = ROOT / 'electronics/outputs'
M = ROOT / 'mechanical/outputs'
A = ROOT / 'analysis/results'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def rows(path):
    return list(csv.DictReader(read(path).splitlines()))


def data(path):
    return json.loads(read(path))


def digest(path):
    with path.open('rb') as fp:
        return hashlib.file_digest(fp, 'sha256').hexdigest()


def archive(path):
    with ZipFile(path) as z:
        assert z.testzip() is None, path
        return set(z.namelist())


def electronics():
    for name in ['DRC.txt', 'F1-DRC.txt']:
        report = read(E / name)
        assert 'Found 0 DRC violations' in report and 'Found 0 unconnected pads' in report
    assert 'ERC messages: 0  Errors 0  Warnings 0' in read(E / 'ERC.txt')
    fab = data(E / 'fab-report.json')
    assert [(p['layers'], p['land_centres']) for p in fab] == [(4, 590), (2, 78)]
    for p in fab:
        path = E / p['archive']
        assert digest(path) == p['sha256'] and archive(path), path
        assert p['opens'] == p['shorts'] == p['islands'] == 0
    assert fab[0]['paste_windows'] == 412
    contact = data(M / 'bearings.json')
    assert contact['fab_sha256'] == fab[0]['sha256'] and len(contact['contacts']) == 12
    parts = rows(E / 'parts.csv')
    assert Counter(r['Operation'] for r in parts) == dict(Top=138, Local=8, DNP=2, Pads=4)
    top = {r['Ref']: r['LCSC'] for r in parts if r['Operation'] == 'Top'}
    bom, cpl = rows(E / 'SMT/BOM.csv'), rows(E / 'SMT/CPL.csv')
    ordered = [(ref.strip(), r['LCSC Part #']) for r in bom for ref in r['Designator'].split(',')]
    assert len(bom) == 35 and len(ordered) == len(cpl) == len(top) == 138
    assert dict(ordered) == top and {r['Designator'] for r in cpl if r['Layer'] == 'Top'} == set(top)
    print('Board and flex reports, plots and 138 factory placements verified.')


def mechanical():
    model = data(M / 'P63-check.json')
    assert model['revision'] == 'P63' and model['valid_reimport']
    assert model['bounds_mm'] == [-2.15, -4.2, 0, 51.95, 70.3, 6.3]
    assert model['leaves'] == sum(model['groups'].values()) == 200 and model['board_components'] == 145
    assert model['solid_tests'] >= 400 and not model['overlap_mm3']
    for field, path in [('board', 'design/OSM.kicad_pcb'), ('flex', 'flex/P63-F1.kicad_pcb')]:
        assert digest(E.parent / path) == model[field + '_sha256'], path
    with ZipFile(M / 'OSM-P63-STEP.zip') as z, z.open('OSM-P63.step') as fp:
        assert hashlib.file_digest(fp, 'sha256').hexdigest() == model['sha256']
    viewer = read(M / 'OSM-P63.html')
    payload = json.loads(re.search(r'id="payload">(.*?)</script>', viewer, re.S).group(1))
    assert len(payload['parts']) == 200 and all(p['color'] for p in payload['parts'])
    assert {p['title'] for p in payload['parts']} == set(model['envelopes_mm'])
    report = data(M / 'fabrication.json')
    assert len(report['fit']) == 55 and all(r[-1] == 0 for r in report['fit'])
    assert len(report['contacts']) == 4 and [t['poses'] for t in report['travel'].values()] == [15, 15]
    kit = archive(M / 'P63-print-and-cut.zip')
    meshes = rows(M / 'print-check.csv')
    assert len(meshes) == len(report['stl']) == 11
    for row in meshes:
        path = row['STL']
        assert row['connected'] == '1' and row['oriented_edges'] == 'pass', path
        assert path in kit and digest(M.parent / path) == row['sha256'], path
    for name, count in [('case/P63-working-parts.3mf', 6), ('practice/P63-dry.3mf', 5)]:
        with ZipFile(M.parent / name) as z:
            plate = ET.fromstring(z.read('3D/3dmodel.model'))
            assert len(plate.findall('.//{*}item')) == count, name
    print('200-part STEP and viewer, fit results, 11 meshes and both 3MF plates verified.')


def analysis():
    runs = data(A / 'runs.json')
    assert len(runs) == 55 and max(abs(r['balance_err_N']) for r in runs) < 1e-6
    square = [r for r in runs if r['model'] == 'square']
    assert len(square) == 6 and max(abs(r['w_max_mm']/r['reference_mm'] - 1) for r in square) < 0.006
    assert archive(A / 'inputs.zip') == {r['name'] + '/' + f for r in runs
                                        for f in ['plate.msh', 'case.sif', 'plate/mesh.names']}
    maps = archive(A / 'maps.zip')
    fields = {s[:-4] for s in maps if s.endswith('.vtu')}
    assert len(fields) == 24 and all(s + '.csv' in maps for s in fields)
    results = data(A / 'coupled.json')
    assert [len(results[t]) for t in ['nominal', 'sensitivity', 'convergence']] == [6, 90, 6]
    print('55 solver inputs, result summaries and 24 field map pairs verified.')


def link(page, url):
    parsed = urlsplit(url)
    if parsed.scheme in {'https', 'http', 'data', 'mailto'} or not parsed.path:
        return
    target = (page.parent / unquote(parsed.path)).resolve()
    assert target.is_relative_to(ROOT) and target.exists(), (page.name, url)
    while target != ROOT:
        assert target.name in {p.name for p in target.parent.iterdir()}, url
        target = target.parent


class Links(HTMLParser):
    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in {'href', 'src'} and value:
                link(self.page, value)


def documents():
    for page in [ROOT / 'index.html', M / 'OSM-P63.html']:
        parser = Links()
        parser.page = page
        parser.feed(read(page))
        parser.close()
    for folder in ['', 'analysis', 'electronics', 'mechanical', 'tools']:
        page = ROOT / folder / 'README.md'
        for url in re.findall(r'\[[^\]]*\]\(([^)]+)\)', read(page)):
            link(page, url)
    for pdf in [E/'P63-layers.pdf', E/'P63-schematic.pdf', M/'Case-drawings.pdf', M/'P63-board-and-fixtures.pdf']:
        assert pdf.read_bytes().startswith(b'%PDF'), pdf
    print('Local documentation links and drawing files verified.')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Enable assertions by running without -O.')
    electronics()
    mechanical()
    analysis()
    documents()
