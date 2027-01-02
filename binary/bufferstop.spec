# Builds dist/bufferstop, one file that needs no Python. On Windows it is a folder, because unpacking
# one file at each start took two seconds there, and a program that is ended leaves another running:
#   uv run --isolated --managed-python --group binary pyinstaller binary/bufferstop.spec
# The Python that uv manages also runs on older Linux systems. The system's own may not.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

API = Path(SPECPATH).parent / "src/bufferstop/api"
if not (API / "page/index.html").is_file():
    raise SystemExit("Build the web page first: (cd frontend && npm ci && npm run build)")

analysis = Analysis(
    ["program.py"],
    datas=[
        *collect_data_files("bufferstop"),  # Everything but code, such as the page.
        # Alembic reads the migrations as source files.
        (str(API / "migrations/*.py"), "bufferstop/api/migrations"),
        (str(API / "migrations/versions/*.py"), "bufferstop/api/migrations/versions"),
        # Versions, and the licenses of everything in the file.
        *copy_metadata("bufferstop", recursive=True),
    ],
    hiddenimports=collect_submodules("bufferstop", lambda name: ".migrations" not in name),
    excludes=["setuptools"],
)
# Every Linux system has this one, and a copy from a new system fails on an older one.
binaries = [entry for entry in analysis.binaries if not entry[0].startswith("libgcc_s.")]
folder = sys.platform == "win32"
program = EXE(
    PYZ(analysis.pure),
    analysis.scripts,
    *([] if folder else [binaries, analysis.datas]),
    exclude_binaries=folder,
    name="bufferstop",
    upx=False,
)
if folder:
    COLLECT(program, binaries, analysis.datas, name="bufferstop", upx=False)
