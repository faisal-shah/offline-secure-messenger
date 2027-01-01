"""Rebuild P63 outputs using the KiCad projects and parts lists in this folder."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TEMP = ROOT / 'build'


def run(*cmd, cwd=ROOT):
    print('›', *(str(v) for v in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


def rebuild(args):
    if not __debug__ or os.environ.get('PYTHONOPTIMIZE'):
        raise SystemExit('Run Python without -O so that the design checks execute.')
    TEMP.mkdir(exist_ok=True)
    os.environ.pop('PYTHONPATH', None)
    os.environ.update(TMP=str(TEMP), TEMP=str(TEMP), XDG_CACHE_HOME=str(TEMP),
                      MPLCONFIGDIR=str(TEMP), PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1',
                      OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1')
    ki = os.environ.get('KICAD_CLI') or shutil.which('kicad-cli')
    if ki:
        ki = str(Path(ki).resolve())
        os.environ['KICAD_CLI'] = ki
    if args.phase in {'electronics', 'all', 'cad', 'publish'} and not ki:
        raise SystemExit('Set KICAD_CLI or add the KiCad 10 bin directory to PATH.')
    cad = str(args.cad.absolute())
    py = sys.executable
    if args.phase in {'electronics', 'all'}:
        for tool in ['release', 'copper', 'impedance']:
            run(py, 'tools/'+tool+'.py', cwd=ROOT/'electronics')
    if args.phase in {'cad', 'all'}:
        run(ki, 'pcb', 'export', 'step', '--user-origin', '100x70mm', '--force',
            '--include-pads', '--no-extra-pad-thickness', '--cut-vias-in-body',
            '--no-dnp', '-o', 'build/PCBA.step', 'electronics/design/OSM.kicad_pcb')
        for tool in ['assemble', 'fixtures', 'parts']:
            run(cad, 'mechanical/tools/'+tool+'.py')
        for tool in ['plates', 'fixture_check', 'bearings']:
            run(py, 'mechanical/tools/'+tool+'.py')
        run('node', 'mechanical/viewer/build.cjs')
        run(py, 'mechanical/tools/shots.py')
    if args.phase in {'fem', 'all'}:
        for tool in ['study', 'coupled', 'fields']:
            run(py, 'analysis/tools/'+tool+'.py')
    if args.phase in {'publish', 'all'}:
        run(py, 'mechanical/tools/board_drawings.py')
        run(py, 'mechanical/tools/sheets.py')
        run(py, 'tools/site.py')
        run(py, 'tools/browser_test.py')
        run(py, 'tools/verify.py')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('phase', choices=['all','electronics','cad','fem','publish'],
                    help='publish generates documents and runs local checks. All phases run locally.')
    ap.add_argument('--cad', type=Path, default=Path(sys.executable), help='CAD Python executable')
    rebuild(ap.parse_args())
