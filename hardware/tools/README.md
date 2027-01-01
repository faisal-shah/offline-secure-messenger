# Rebuild P63

The checked-in STEP, browser pages, drawings, 3MF plates, Gerbers and analysis files open directly. Generation is optional. Run these commands from `hardware/`. Keep the folder intact. The scripts read native KiCad files, tabulated electrical constraints and the parametric mechanical model. All intermediate files can be generated locally. This workflow does not contact a supplier, submit files or build firmware.

## Quick check

`python tools/verify.py` uses the Python standard library. It checks both fabrication packages, the board and flex checksums associated with the STEP, 3MF objects, STL checksums, plots, solver inputs, outputs, documentation links and viewer payload. Use Python 3.11 or newer and keep assertions enabled.

## Environment for regeneration

- KiCad 10.0.8 with symbols, footprints and 3D libraries. Make `kicad-cli` available on PATH or set `KICAD_CLI`. The KiCad projects use the standard KiCad 10 environment variables and relative project paths. Supply the standard footprint, symbol and 3D directories if your installation uses custom paths.
- Two Python environments. The drawing, test and numerical tools use Python 3.14. The CAD environment uses Python 3.13 and build123d 0.13. See [general packages](requirements.txt) and [CAD packages](requirements-cad.txt). Use the pinned Open Cascade wheels together.
- [Elmer 26.1](https://www.csc.fi/web/elmer) with `ElmerGrid`, `ElmerSolver`, Smitc and UMFPACK on PATH. Local Chrome for headless Playwright. Node.js and npm for the standalone 3D viewer. Its [locked dependencies](../mechanical/viewer/package-lock.json) include Three.js and esbuild.
- Use a working copy. Rebuilding writes new generated files. The folder names `build/`, `electronics/build/` and `node_modules/` are ignored. Native boards are read as inputs. Rerun the full build after a physical change. A STEP includes supplier envelopes and panel and wiring assumptions alongside the KiCad board geometry.

### Example on Windows

With KiCad, Chrome, Node, Elmer and the two Python versions installed, use PowerShell and [uv](https://docs.astral.sh/uv/). The install commands require access to the package registries.

```powershell
New-Item -ItemType Directory -Force -Path build | Out-Null
$work = (Resolve-Path build).Path
$env:TMP = $env:TEMP = $env:MPLCONFIGDIR = $env:XDG_CACHE_HOME = $work
$env:UV_CACHE_DIR = Join-Path $work 'uv'
$env:npm_config_cache = Join-Path $work 'npm'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
$env:KICAD_CONFIG_HOME = Join-Path $work 'kicad'
$env:KICAD_CLI = 'C:\Program Files\KiCad\10.0\bin\kicad-cli.exe'
$env:KICAD10_FOOTPRINT_DIR = 'C:\Program Files\KiCad\10.0\share\kicad\footprints'
$env:KICAD10_SYMBOL_DIR = 'C:\Program Files\KiCad\10.0\share\kicad\symbols'
$env:KICAD10_3DMODEL_DIR = 'C:\Program Files\KiCad\10.0\share\kicad\3dmodels'
uv venv build/tools --python 3.14
uv venv build/cad --python 3.13
$py = (Resolve-Path build/tools/Scripts/python.exe).Path
$cad = (Resolve-Path build/cad/Scripts/python.exe).Path
uv pip install --python $py -r tools/requirements.txt
uv pip install --python $cad -r tools/requirements-cad.txt
npm.cmd ci --prefix mechanical/viewer --no-audit --no-fund
& $py tools/rebuild.py all --cad $cad
```

On other hosts use the platform's Python executable paths and the `npm` command. The browser uses the `chrome` channel. Use the indicated Windows environment to match font metrics on the drawing pages.

## Build sequence

[rebuild.py](rebuild.py) runs four phases. They may also be invoked individually in the order shown with `python tools/rebuild.py PHASE --cad PATH_TO_CAD_PYTHON`. Each phase consumes the preceding results.

1. `electronics` runs KiCad ERC, DRC with schematic parity, plot export, placement reconciliation, the paste filter and independent connectivity checks. It regenerates the PDFs, Gerbers, drill and test data and estimates straight-section impedances. The input parts ledger, pinout, contact coordinates, flex map, positions, SMT lists, local operations and pricing are maintained explicitly. Update these with design changes before accepting a new export. Never replace the filtered stencil with a default plot.
2. `cad` exports the populated board in the carrier coordinate frame, builds and reopens the full STEP, tests interferences, compresses the STEP for distribution, constructs the jigs and printable parts, and checks bearing contact areas against the plots. It generates the 3D viewer from the verified STEP mesh and renders the preview images.
3. `fem` generates meshes and Elmer inputs for 55 load cases. It solves the plates, couples the unilateral post reactions and exports data archives and browser map grids. Cached solves are reused when their input code is unchanged. For a fresh solve, use a clean checkout or new working directory.
4. `publish` is local document generation. It reads the CAD and solver intermediates, produces the PDFs, HTML and print kit, then runs browser and file checks. Page 3 of the A4 PDF includes X and Y scale bars checked against 50 mm.

CAD headers, PDF timestamps and ZIP metadata can vary between runs. Compare geometry, netlists, rendered pages, field values and checks within a build. Keep the verified STEP and the matching reports together. The checksum check detects a file change after export. It cannot validate real parts or signify vendor approval.
