# PyInstaller build for the single tooltrace executable (window when double-clicked, command line otherwise).
# Build with:  pyinstaller tooltrace.spec
#
# Compared with a plain `pyinstaller --onefile` build this leaves out parts of Python and Tcl/Tk that
# tooltrace never uses, to keep the download small. If a new feature needs one of them, remove it from
# EXCLUDES (the release job runs `demo` and `bench` on the built exe, so a missing module shows up there).
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

EXCLUDES = [
    # OpenSSL (~2 MB): no network use, and hashlib falls back to Python's built-in SHA-256 without it.
    "ssl", "_ssl", "_hashlib",
    # Network and mail modules. (urllib.request, http and email stay: xml.sax.saxutils imports them.)
    "xmlrpc", "ftplib", "smtplib", "imaplib", "poplib", "mailbox",
    # Compression codecs only reached through archive helpers tooltrace does not call.
    "lzma", "_lzma", "bz2", "_bz2", "tarfile",
    # Developer and runtime machinery.
    "unittest", "doctest", "pydoc", "pydoc_data", "pdb", "_pydecimal", "multiprocessing", "asyncio",
    "concurrent", "sqlite3", "_sqlite3", "tkinter.test", "idlelib", "turtle", "turtledemo", "lib2to3",
    "setuptools", "pkg_resources", "distutils", "pip", "pytest", "_pytest", "lxml",
]

# Tcl/Tk data the window never needs: time zones and translations (used only by Tcl's `clock`, and
# by Tk's own dialogs, which on Windows are the native ones), and Tk's sample images.
DROP_DATA = ("_tcl_data/tzdata/", "_tcl_data/msgs/", "_tk_data/msgs/", "_tk_data/images/")

a = Analysis(
    ["src/tooltrace/__main__.py"],
    pathex=["src"],
    # tzdata: place-name time zones for the journal; Windows has no system copy.
    datas=collect_data_files("sv_ttk") + collect_data_files("tzdata"),
    hiddenimports=collect_submodules("Evtx") + collect_submodules("tzdata"),
    excludes=EXCLUDES,
    optimize=2,  # strip docstrings and asserts
)
a.datas = [d for d in a.datas if not d[0].replace("\\", "/").startswith(DROP_DATA)]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="tooltrace",
    console=True,
    upx=False,  # UPX-packed executables are often flagged by antivirus
)
