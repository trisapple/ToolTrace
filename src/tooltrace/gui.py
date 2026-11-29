"""ToolTrace desktop window.

Pick the evidence, optionally export the change journal, run the analysis, and
review each tool call next to the disk evidence it was linked to. The window is
a front end to the same pipeline the command line uses, so results are identical.
"""
from __future__ import annotations

import os
import queue
import re
import subprocess
import sys
import threading
import traceback
import webbrowser
import zlib
from datetime import datetime
from pathlib import Path

import tkinter as tk
from fractions import Fraction
from tkinter import filedialog, messagebox, ttk

try:  # Windows 11 style controls with light and dark versions
    import sv_ttk
except ImportError:
    sv_ttk = None

from .apps.base import is_app_ui_call
from .correlate import Settings
from .evidence import Evidence
from .model import iso
from .evidence import parse_timestamp
from .host.fsutil import parse_tz
from .pipeline import APP_GROUPS, HostInputs, collect_apps, journal_kind, run

IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
LIGHT = {"bg": "#EEF1F4", "panel": "#FFFFFF", "ink": "#1C2833", "muted": "#5D6D7A", "accent": "#1D5C96",
         "line": "#D5DCE2", "raised": "#E3E8ED", "select": "#D6E4F2", "trough": "#DCE3EA",
         "accent_active": "#174C7C", "accent_disabled": "#8FA9C1", "on_accent_disabled": "#F0F4F8",
         "high": "#1E7A4C", "medium": "#8F6400", "low": "#A04A1A", "alert": "#B3261E", "warning": "#8F6400"}
DARK = {"bg": "#1E1F22", "panel": "#2B2D31", "ink": "#E3E5E8", "muted": "#9BA4AE", "accent": "#2F72B5",
        "line": "#40444B", "raised": "#383B41", "select": "#2E4A68", "trough": "#26282C",
        "accent_active": "#3D86CC", "accent_disabled": "#34465A", "on_accent_disabled": "#8C98A4",
        "high": "#5CC48F", "medium": "#E0B04A", "low": "#E8946A", "alert": "#FF7B72", "warning": "#E3B341"}
# Windows without sv-ttk: the native theme and system colours (light only).
WINDOWS_LIGHT = {**LIGHT, "bg": "SystemButtonFace", "panel": "SystemWindow", "ink": "SystemWindowText",
                 "muted": "#5F6368"}
# Windows: the Sun Valley theme, which follows Windows 11's own controls in light and dark.
SV_LIGHT = {**LIGHT, "bg": "#FAFAFA", "panel": "#FAFAFA", "ink": "#1C1C1C", "muted": "#616161",
            "line": "#E5E5E5", "raised": "#F0F0F0", "select": "#CCE4F7"}
SV_DARK = {**DARK, "bg": "#1C1C1C", "panel": "#1C1C1C", "ink": "#FAFAFA", "muted": "#A0A0A0",
           "line": "#2F2F2F", "raised": "#2A2A2A", "select": "#264F78"}
SV_FONTS = {"SunValleyCaptionFont": (9, "normal"), "SunValleyBodyFont": (10, "normal"),
            "SunValleyBodyStrongFont": (10, "bold"), "SunValleyBodyLargeFont": (13, "normal"),
            "SunValleySubtitleFont": (15, "bold"), "SunValleyTitleFont": (20, "bold"),
            "SunValleyTitleLargeFont": (28, "bold"), "SunValleyDisplayFont": (48, "bold")}
USE_SUN_VALLEY = IS_WINDOWS and sv_ttk is not None
LEVELS = ("high", "medium", "low")
SEVERITIES = ("alert", "warning", "info")
APP_SHORT = {"claude_desktop": "Claude Desktop", "cowork": "Cowork", "claude_code": "Claude Code",
             "chatgpt": "ChatGPT"}
APP_LABELS = {"claude_desktop": "Claude Desktop (MCP)", "cowork": "Claude Cowork (agent tasks)", "claude_code": "Claude Code",
              "chatgpt": "ChatGPT desktop"}
GROUP_LABELS = {"claude": "Claude (Desktop, Cowork, Code)", "chatgpt": "ChatGPT desktop"}
APPROVAL_LABELS = {"approved_individually": "Approved by user", "auto_approved": "Allowed automatically",
                   "scheduled": "Scheduled task", "undetermined": "Undetermined", "denied": "Denied"}


def _result_label(c) -> str:
    """What became of the call once it ran: approval says only whether it was allowed to start."""
    code = c.arguments.get("exit_code")
    if c.is_error:
        return f"Failed (exit {code})" if isinstance(code, int) else "Failed"
    if c.result is not None or c.result_timestamp is not None or isinstance(code, int):
        return "Succeeded"
    return "Not recorded"


_SCALE = 1.0  # display scale relative to 96 DPI, set in main() once the window exists


def _px(n):
    """Scale a pixel size designed at 100% to the current display scale."""
    if isinstance(n, (tuple, list)):
        return tuple(_px(v) for v in n)
    return int(round(n * _SCALE))


def _autohide(bar, show, hide):
    """A yscrollcommand that hides the scroll bar while all content is visible."""
    def _set(first, last):
        bar.set(first, last)
        if float(first) <= 0.0 and float(last) >= 1.0:
            if bar.winfo_manager():
                hide()
        elif not bar.winfo_manager():
            show()
    return _set


def _enable_dpi_awareness() -> None:
    """Make the process DPI-aware. Must run before tk.Tk() so Tk reads the real DPI."""
    if not IS_WINDOWS:
        return
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # system DPI aware
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _apply_scaling(root: tk.Tk) -> None:
    """Size fonts (points) and fixed pixel sizes to the display's DPI."""
    global _SCALE
    dpi = 0.0
    if IS_WINDOWS:
        try:
            import ctypes
            dpi = float(ctypes.windll.user32.GetDpiForSystem())
        except Exception:
            dpi = 0.0
    if dpi <= 0:
        dpi = root.winfo_fpixels("1i")
    _SCALE = max(dpi / 96.0, 1.0)
    root.tk.call("tk", "scaling", dpi / 72.0)


def _prefers_dark() -> bool:
    """Whether the window should be dark: TOOLTRACE_THEME=dark|light, else the system setting."""
    forced = os.environ.get("TOOLTRACE_THEME", "").strip().lower()
    if forced in ("dark", "light"):
        return forced == "dark"
    try:
        if IS_WINDOWS:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
                return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
        if IS_MAC:
            r = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"], capture_output=True,
                               text=True, timeout=2)
            return r.stdout.strip().lower() == "dark"
        if "dark" in os.environ.get("GTK_THEME", "").lower():
            return True
        r = subprocess.run(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
                           capture_output=True, text=True, timeout=2)
        return "dark" in r.stdout.lower()
    except Exception:
        return False


def _dark_title_bar(root: tk.Tk, dark: bool) -> None:
    """Windows 10 and 11: draw the title bar dark or light to match the window."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        value = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE, 19 before Windows 10 20H1
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value),
                                                          ctypes.sizeof(value)) == 0:
                break
        # Redraw the frame now rather than at the next activation.
        ctypes.windll.user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0020)
    except Exception:
        pass


_SV_PIXEL_OPTION = re.compile(r"(-(?:border|padding|width|height|sashthickness))(\s+)(\{[-\d\s]*\}|-?\d+)(?![\w.])")


def _scale_tcl_pixels(script: str, ratio: Fraction) -> str:
    """Multiply the pixel sizes in a Sun Valley theme script (borders, padding, element sizes) by ratio."""
    def scale(m):
        sizes = re.sub(r"-?\d+", lambda n: str(round(int(n.group()) * ratio)), m.group(3))
        return m.group(1) + m.group(2) + sizes
    return _SV_PIXEL_OPTION.sub(scale, script)


def _load_sun_valley(root: tk.Tk) -> None:
    """Load Sun Valley sized for the display.

    The theme is drawn from fixed-size images, with borders, padding, element sizes and fonts given
    in pixels. The theme scripts are run with those pixel sizes scaled, the images are resized to
    match, and the fonts are given point sizes so Tk scales them.
    """
    if hasattr(root, "_sv_ttk_loaded"):
        return
    ratio = Fraction(round(_SCALE * 4), 4)
    base = Path(sv_ttk.__file__).with_name("sv.tcl").parent
    call = root.tk.call
    for name in ("light", "dark"):
        path = base / "theme" / f"{name}.tcl"
        call("info", "script", str(path))  # the theme finds its images next to [info script]
        root.tk.eval(_scale_tcl_pixels(path.read_text(encoding="utf-8"), ratio))
    main = (base / "sv.tcl").read_text(encoding="utf-8")
    main = re.sub(r"^source \[file join .*theme (light|dark)\.tcl\]\s*$", "", main, flags=re.M)
    call("info", "script", str(base / "sv.tcl"))
    root.tk.eval(main)
    call("info", "script", "")
    root._sv_ttk_loaded = True  # tells sv_ttk the theme is already loaded
    for name, (size, weight) in SV_FONTS.items():
        call("font", "configure", name, "-family", "Segoe UI" if IS_WINDOWS else "TkDefaultFont",
             "-size", size, "-weight", weight)
    if ratio == 1:
        return
    for ns in ("sv_dark", "sv_light"):
        for key in root.tk.splitlist(root.tk.eval(f"array names ttk::theme::{ns}::I")):
            img = root.tk.eval(f"set ttk::theme::{ns}::I({key})")
            w, h = call("image", "width", img), call("image", "height", img)
            if not w or not h:
                continue
            big = tk.PhotoImage(master=root)
            call(big, "copy", img, "-zoom", ratio.numerator)
            call(img, "blank")
            call(img, "configure", "-width", w * ratio.numerator // ratio.denominator,
                 "-height", h * ratio.numerator // ratio.denominator)
            call(img, "copy", big, "-subsample", ratio.denominator)
            del big
    _smooth_check_boxes(root, base / "theme", ratio)


def _smooth_check_boxes(root: tk.Tk, theme_dir: Path, ratio: Fraction) -> None:
    """Replace the whole-pixel zoom of the ticked checkboxes with smooth images (see sprites.py)."""
    from . import sprites
    call = root.tk.call
    for name, ns in (("light", "sv_light"), ("dark", "sv_dark")):
        try:
            sheet = sprites.read_png(theme_dir / f"spritesheet_{name}.png")
            info = sprites.sprite_info(theme_dir / f"sprites_{name}.tcl")
        except (OSError, ValueError, zlib.error):
            continue  # an unexpected sheet: keep the zoomed images
        for key, box in info.items():
            if not sprites.is_checked_box(key) or box[2:] != (20, 20):
                continue
            img = root.tk.eval(f"set ttk::theme::{ns}::I({key})")
            w, h, rgba = sprites.checked_box(sheet, box, float(ratio))
            if (w, h) != (call("image", "width", img), call("image", "height", img)):
                continue
            call(img, "put", sprites.png_base64(w, h, rgba), "-format", "png", "-to", 0, 0)


def _sentences(text):
    """Split prose into sentences at '. ' before a capital or '(' so dotted paths stay whole."""
    return [t[0].upper() + t[1:] for t in re.split(r"(?<=\.)\s+(?=[A-Z(])", text.strip()) if t]


def _font(size=10, weight="normal"):
    family = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"
    return (family, size, weight)


# Places whose clocks change for daylight saving, for the journal time zone list. A fixed offset
# would put times from the other half of the year an hour out.
TZ_PLACES = ["America/Anchorage", "America/Chicago", "America/Denver", "America/Halifax", "America/Los_Angeles",
             "America/Mexico_City", "America/New_York", "America/Santiago", "America/St_Johns",
             "America/Sao_Paulo", "Asia/Jerusalem", "Asia/Tehran", "Atlantic/Azores", "Australia/Adelaide",
             "Australia/Hobart", "Australia/Melbourne", "Australia/Sydney", "Europe/Amsterdam", "Europe/Athens",
             "Europe/Berlin", "Europe/Dublin", "Europe/Helsinki", "Europe/Lisbon", "Europe/London",
             "Europe/Madrid", "Europe/Paris", "Europe/Rome", "Europe/Stockholm", "Europe/Warsaw",
             "Pacific/Auckland"]
# UTC offsets in use somewhere in the world, for places that keep one offset all year.
TZ_OFFSETS = ["-12:00", "-11:00", "-10:00", "-09:30", "-09:00", "-08:00", "-07:00", "-06:00", "-05:00",
              "-04:00", "-03:30", "-03:00", "-02:00", "-01:00", "UTC", "+01:00", "+02:00", "+03:00", "+03:30",
              "+04:00", "+04:30", "+05:00", "+05:30", "+05:45", "+06:00", "+06:30", "+07:00", "+08:00",
              "+08:45", "+09:00", "+09:30", "+10:00", "+10:30", "+11:00", "+12:00", "+12:45", "+13:00", "+14:00"]


def _tz_choices() -> list[str]:
    """The list's entries: this computer's zone first, labelled with its current offset, then UTC,
    places with daylight saving, and fixed offsets."""
    off = datetime.now().astimezone().strftime("%z")
    offsets = [o for o in TZ_OFFSETS if o != "UTC"]
    return [f"local (UTC{off[:3]}:{off[3:]})", "UTC"] + TZ_PLACES + offsets


def _tz_value(choice: str) -> str:
    """'local (UTC+08:00)' -> 'local'; other entries are already what parse_tz takes."""
    choice = choice.strip()
    return "local" if not choice or choice.startswith("local") else choice


def _default_report_dir() -> str:
    desktop = Path.home() / "Desktop"
    base = desktop if desktop.is_dir() else Path.cwd()
    return str(base / f"tooltrace_report_{datetime.now():%Y%m%d_%H%M}")


def _is_admin() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _target(args: dict) -> str:
    for k in ("file_path", "path", "source", "command", "destination", "url"):
        if isinstance(args.get(k), str):
            v = args[k]
            return v if len(v) < 70 else v[:67] + "..."
    return ""


class ToolTraceApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.case = None
        self.report_path: str | None = None
        self.jobs: queue.Queue = queue.Queue()
        self.row_data: dict[tuple, tuple] = {}
        self._cells: dict[str, dict] = {}  # table -> row id -> [full values, shown values]
        self._char_w: dict[str, dict] = {}  # table font -> character -> width
        self._render_queued: set[str] = set()
        self.dark = _prefers_dark() if USE_SUN_VALLEY or not IS_WINDOWS else False
        self.pal = LIGHT

        root.title("ToolTrace")
        w, h = _px(1280), _px(780)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f"{min(w, sw - 40)}x{min(h, sh - 80)}")
        root.minsize(min(_px(1040), sw - 40), min(_px(620), sh - 80))
        self._styles()
        self._layout()
        self._restyle_widgets()
        if USE_SUN_VALLEY:
            self.root.after_idle(self._restyle_widgets)  # after Sun Valley recolours the Tk widgets
            _dark_title_bar(root, self.dark)
        self.root.after(150, self._poll)
        if IS_MAC:  # Tk on macOS announces appearance changes
            for seq in ("<<LightAqua>>", "<<DarkAqua>>"):
                root.bind(seq, lambda e: self._follow_system(), add="+")
        elif USE_SUN_VALLEY and not os.environ.get("TOOLTRACE_THEME"):
            self.root.after(2000, self._watch_theme)

    # ------------------------------------------------------------------ styling
    def _styles(self):
        st = ttk.Style(self.root)
        if USE_SUN_VALLEY:
            self._sun_valley_styles(st)
            return
        if IS_WINDOWS and "vista" in st.theme_names():
            self.pal = WINDOWS_LIGHT
            self._native_styles(st)
            return
        self.pal = p = DARK if self.dark else LIGHT
        bg, panel, ink, muted, line, raised = p["bg"], p["panel"], p["ink"], p["muted"], p["line"], p["raised"]
        st.theme_use("clam")
        st.configure(".", background=bg, foreground=ink, font=_font(), bordercolor=line, lightcolor=panel,
                     darkcolor=line, troughcolor=p["trough"], fieldbackground=panel, selectbackground=p["select"],
                     selectforeground=ink, insertcolor=ink)
        st.map(".", background=[("disabled", bg)], foreground=[("disabled", muted)])
        st.configure("Panel.TFrame", background=panel)
        st.configure("Setup.TFrame", background=bg)
        st.configure("TLabel", background=bg, foreground=ink)
        st.configure("Muted.TLabel", foreground=muted, font=_font(9))
        st.configure("Section.TLabel", font=_font(10, "bold"))
        st.configure("Count.TLabel", background=panel, font=_font(18, "bold"))
        st.configure("CountCaption.TLabel", background=panel, foreground=muted, font=_font(9))
        st.configure("Title.TLabel", font=_font(14, "bold"))
        st.configure("TCheckbutton", background=bg, indicatorbackground=panel, indicatorforeground=p["accent"],
                     upperbordercolor=line, lowerbordercolor=line)
        st.map("TCheckbutton", background=[("active", bg)],
               indicatorbackground=[("pressed", raised), ("disabled", bg)])
        st.configure("TEntry", fieldbackground=panel, foreground=ink, bordercolor=line, lightcolor=line,
                     darkcolor=line, insertcolor=ink)
        st.map("TEntry", lightcolor=[("focus", p["accent"])], bordercolor=[("focus", p["accent"])])
        st.configure("TButton", padding=_px((10, 5)), background=panel, foreground=ink, bordercolor=line,
                     lightcolor=panel, darkcolor=panel)
        st.map("TButton", background=[("disabled", bg), ("pressed", p["line"]), ("active", raised)],
               lightcolor=[("pressed", p["line"]), ("active", raised)],
               darkcolor=[("pressed", p["line"]), ("active", raised)], foreground=[("disabled", muted)])
        st.configure("Primary.TButton", background=p["accent"], foreground="#FFFFFF", bordercolor=p["accent"],
                     lightcolor=p["accent"], darkcolor=p["accent"], font=_font(10, "bold"), padding=_px((14, 7)))
        st.map("Primary.TButton",
               background=[("disabled", p["accent_disabled"]), ("active", p["accent_active"])],
               lightcolor=[("disabled", p["accent_disabled"]), ("active", p["accent_active"])],
               darkcolor=[("disabled", p["accent_disabled"]), ("active", p["accent_active"])],
               foreground=[("disabled", p["on_accent_disabled"])])
        st.configure("Treeview", background=panel, fieldbackground=panel, foreground=ink, rowheight=_px(24),
                     bordercolor=line, lightcolor=line, darkcolor=line)
        st.configure("Treeview.Heading", background=raised, foreground=ink, font=_font(9, "bold"),
                     relief="flat", padding=_px((12, 4)), bordercolor=line, lightcolor=raised, darkcolor=line)
        st.map("Treeview.Heading", background=[("active", p["line"])])
        st.map("Treeview", background=[("selected", p["select"])], foreground=[("selected", ink)])
        st.configure("TNotebook", background=bg, borderwidth=0, bordercolor=line, lightcolor=panel, darkcolor=line)
        st.configure("TNotebook.Tab", padding=_px((14, 6)), background=raised, foreground=ink, bordercolor=line,
                     lightcolor=raised, darkcolor=line)
        st.map("TNotebook.Tab", background=[("selected", panel), ("active", p["line"])],
               lightcolor=[("selected", panel)])
        st.configure("Horizontal.TProgressbar", background=p["accent"], troughcolor=p["trough"], bordercolor=line,
                     lightcolor=p["accent"], darkcolor=p["accent"], arrowsize=_px(14))
        st.configure("TScrollbar", background=raised, troughcolor=p["trough"], bordercolor=line, arrowcolor=muted,
                     lightcolor=raised, darkcolor=raised)
        st.map("TScrollbar", background=[("pressed", p["line"]), ("active", p["line"]), ("disabled", p["trough"])],
               arrowcolor=[("disabled", line)])
        st.configure("TPanedwindow", background=bg)
        st.configure("Sash", background=bg, lightcolor=bg, bordercolor=bg, gripcount=0)
        # The clam theme draws these elements at fixed pixel sizes, so scale them with the display.
        st.configure("TScrollbar", arrowsize=_px(14), sliderlength=_px(30))
        st.configure("TCheckbutton", indicatorsize=_px(12), indicatormargin=_px((1, 1, 6, 1)))
        st.configure("Sash", sashthickness=_px(6))

    def _sun_valley_styles(self, st):
        """Windows: the Sun Valley theme, in the light or dark version that matches the system."""
        _load_sun_valley(self.root)
        sv_ttk.set_theme("dark" if self.dark else "light", self.root)
        self.pal = p = SV_DARK if self.dark else SV_LIGHT
        st.configure("Panel.TFrame", background=p["panel"])
        st.configure("Setup.TFrame", background=p["bg"])
        st.configure("Muted.TLabel", foreground=p["muted"], font=_font(9))
        st.configure("Section.TLabel", font=_font(10, "bold"))
        st.configure("Count.TLabel", background=p["panel"], font=_font(18, "bold"))
        st.configure("CountCaption.TLabel", background=p["panel"], foreground=p["muted"], font=_font(9))
        st.configure("Title.TLabel", font=_font(14, "bold"))
        # Analyze uses the theme's accent button.
        st.layout("Primary.TButton", st.layout("Accent.TButton"))
        st.configure("Primary.TButton", **st.configure("Accent.TButton"))
        st.map("Primary.TButton", **st.map("Accent.TButton"))
        st.configure("Treeview", rowheight=self.root.tk.call("font", "metrics", "SunValleyBodyFont",
                                                             "-linespace") + _px(8))
        st.configure("Treeview.Heading", padding=_px((12, 4)))

    def _restyle_widgets(self):
        """Colour the classic Tk widgets and row tags, which ttk styles do not reach."""
        p = self.pal
        self.root.configure(bg=p["bg"])
        self.settings_canvas.configure(bg=p["bg"])
        for text in (self.log, self.details):
            text.configure(bg=p["panel"], fg=p["ink"])
            if p is not WINDOWS_LIGHT:  # the native theme keeps the system's cursor and selection colours
                text.configure(insertbackground=p["ink"], selectbackground=p["select"], selectforeground=p["ink"],
                               inactiveselectbackground=p["select"], highlightbackground=p["panel"],
                               highlightcolor=p["line"])
        tag_colors = {**{k: p[k] for k in LEVELS + SEVERITIES[:2]}, "info": p["muted"]}
        for tree in (self.calls_tree, self.find_tree, self.sess_tree):
            for tag, color in tag_colors.items():
                tree.tag_configure(tag, foreground=color)
            tree.tag_configure("unlinked", foreground=p["muted"])
            tree.tag_configure("failed", foreground=p["warning"])
        for tag, color in tag_colors.items():
            self.details.tag_configure(tag, foreground=color)
        self.details.tag_configure("muted", foreground=p["muted"])
        self._color_alert_counter()
        # Dialogs that Tk draws itself (file pickers on Linux) take their colours from the option database.
        if p in (LIGHT, DARK):  # Sun Valley sets these itself
            for opt, key in (("*Background", "bg"), ("*Foreground", "ink"), ("*selectBackground", "select"),
                             ("*selectForeground", "ink"), ("*insertBackground", "ink"),
                             ("*highlightBackground", "bg"), ("*activeBackground", "raised"),
                             ("*activeForeground", "ink"), ("*Entry.Background", "panel"),
                             ("*Listbox.Background", "panel")):
                self.root.option_add(opt, p[key])

    def _color_alert_counter(self):
        alerts = self.case is not None and any(f.severity == "alert" for f in self.case.findings)
        self.counters["alerts"].configure(foreground=self.pal["alert"] if alerts else self.pal["ink"])

    def _follow_system(self):
        dark = _prefers_dark()
        if dark != self.dark:
            self.dark = dark
            self._styles()
            self._restyle_widgets()
            # Sun Valley recolours Tk widgets when the theme changes, so reapply ours after it.
            self.root.after_idle(self._restyle_widgets)
            self._char_w.clear()
            for tree in (self.calls_tree, self.find_tree, self.sess_tree):
                self._render_rows(tree)
            if USE_SUN_VALLEY:
                _dark_title_bar(self.root, dark)

    def _watch_theme(self):
        self._follow_system()
        self.root.after(2000, self._watch_theme)

    def _native_styles(self, st):
        """Windows: let the vista theme draw controls with the system's own visual styles.

        Only labels and frames are styled here. Buttons, entries, checkboxes, scroll bars,
        tabs, lists and the progress bar keep their native look and scale with the display.
        """
        st.theme_use("vista")
        st.configure(".", font=_font(9))
        p = self.pal
        st.configure("Panel.TFrame", background=p["panel"])
        st.configure("Setup.TFrame", background=p["bg"])
        st.configure("TLabel", background=p["bg"])
        st.configure("TCheckbutton", background=p["bg"])
        st.configure("Muted.TLabel", foreground=p["muted"])
        st.configure("Section.TLabel", font=_font(9, "bold"))
        st.configure("Count.TLabel", background=p["panel"], font=_font(16, "bold"))
        st.configure("CountCaption.TLabel", background=p["panel"], foreground=p["muted"])
        st.configure("Title.TLabel", font=_font(13, "bold"))
        st.configure("Primary.TButton", font=_font(9, "bold"))
        st.configure("Treeview", rowheight=_px(22))
        st.configure("Treeview.Heading", font=_font(9), padding=_px((12, 4)))

    # ------------------------------------------------------------------- layout
    def _layout(self):
        outer = ttk.Frame(self.root, style="Setup.TFrame", padding=_px(16))
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(1, weight=1)
        outer.rowconfigure(0, weight=1)
        self._setup_column(outer).grid(row=0, column=0, sticky="nsw", padx=(0, _px(24)))
        self._results_column(outer).grid(row=0, column=1, sticky="nsew")

    def _file_row(self, parent, label, var, browse, hint=None):
        ttk.Label(parent, text=label).pack(anchor="w", pady=_px((12, 4)))
        row = ttk.Frame(parent, style="Setup.TFrame")
        row.pack(fill="x")
        ttk.Entry(row, textvariable=var, width=30).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse", command=browse, width=8).pack(side="left", padx=_px((8, 0)))
        if hint:
            ttk.Label(parent, text=hint, style="Muted.TLabel", wraplength=_px(320)).pack(anchor="w", pady=_px((4, 0)))

    def _setup_column(self, parent):
        outer = ttk.Frame(parent, style="Setup.TFrame", width=_px(360))
        outer.rowconfigure(0, weight=1)
        outer.columnconfigure(0, weight=1)
        # Settings scroll, while the action buttons below stay fixed so they are always visible.
        canvas = self.settings_canvas = tk.Canvas(outer, highlightthickness=0, width=_px(345))
        vbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        col = ttk.Frame(canvas, style="Setup.TFrame")
        win = canvas.create_window((0, 0), window=col, anchor="nw")
        bar_pad = _px(10)  # keep clear of the Browse buttons

        def _hide_vbar():
            # Reserve the bar's width so the column (and the results beside it) never shifts.
            outer.columnconfigure(1, minsize=vbar.winfo_reqwidth() + bar_pad)
            vbar.grid_remove()
        canvas.configure(yscrollcommand=_autohide(vbar, vbar.grid, _hide_vbar))
        col.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))

        def _wheel(event):
            if col.winfo_height() > canvas.winfo_height():
                delta = -1 if (getattr(event, "delta", 0) > 0 or getattr(event, "num", 0) == 4) else 1
                canvas.yview_scroll(delta, "units")
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            canvas.bind_all(seq, lambda e: _wheel(e) if str(e.widget).startswith(str(outer)) else None, add="+")
        canvas.grid(row=0, column=0, sticky="nsew")
        vbar.grid(row=0, column=1, sticky="ns", padx=(bar_pad, 0))
        fixed = ttk.Frame(outer, style="Setup.TFrame")
        fixed.grid(row=1, column=0, columnspan=2, sticky="ew")

        ttk.Label(col, text="ToolTrace", style="Title.TLabel").pack(anchor="w")
        ttk.Label(col, text="Recover what AI agents did on a Windows machine.",
                  style="Muted.TLabel").pack(anchor="w", pady=_px((2, 8)))

        self.root_var = tk.StringVar(value="C:\\" if IS_WINDOWS else "")
        self.usn_var = tk.StringVar()
        self.tz_var = tk.StringVar(value=_tz_choices()[0])
        self.sysmon_var = tk.StringVar()
        self.snap_var = tk.StringVar()
        self.snap_time_var = tk.StringVar()
        self.out_var = tk.StringVar(value=_default_report_dir())

        ttk.Label(col, text="Evidence", style="Section.TLabel").pack(anchor="w", pady=_px((12, 0)))
        self._file_row(col, "Drive or collection folder", self.root_var, self._browse_root,
                       "Use C:\\ for this computer, or the folder of a mounted image. "
                       "Quit the AI apps first so their files are not locked.")

        ttk.Label(col, text="Disk activity", style="Section.TLabel").pack(anchor="w", pady=_px((20, 0)))
        self._file_row(col, "Change journal export", self.usn_var,
                       lambda: self._browse_file(self.usn_var, [("CSV", "*.csv"), ("All files", "*.*")]),
                       "fsutil CSV, MFTECmd CSV, or the raw $J stream. ToolTrace tells them apart.")
        export_row = ttk.Frame(col, style="Setup.TFrame")
        export_row.pack(fill="x", pady=_px((8, 0)))
        ttk.Button(export_row, text="Export journal now", command=self._export_journal).pack(side="left")
        ttk.Label(export_row, text="needs administrator", style="Muted.TLabel").pack(side="left", padx=_px(10))

        # Options most cases leave alone, hidden until asked for.
        adv_wrap = ttk.Frame(col, style="Setup.TFrame")
        adv_wrap.pack(fill="x", pady=_px((16, 0)))
        adv = ttk.Frame(adv_wrap, style="Setup.TFrame")

        def _toggle_advanced():
            if adv.winfo_ismapped():
                adv.pack_forget()
                adv_btn.configure(text="Show advanced options")
            else:
                adv.pack(fill="x")
                adv_btn.configure(text="Hide advanced options")
        adv_btn = ttk.Button(adv_wrap, text="Show advanced options", command=_toggle_advanced)
        adv_btn.pack(anchor="w")

        tzrow = ttk.Frame(adv, style="Setup.TFrame")
        tzrow.pack(fill="x", pady=_px((12, 0)))
        ttk.Label(tzrow, text="Journal time zone").pack(side="left")
        self.tz_box = ttk.Combobox(tzrow, textvariable=self.tz_var, values=_tz_choices(), state="readonly",
                                   width=18, height=16)
        self.tz_box.pack(side="left", padx=_px(10))
        ttk.Label(adv, text="For fsutil exports, whose times are local. Change it if the journal came from "
                            "a computer in another time zone.",
                  style="Muted.TLabel", wraplength=_px(320)).pack(anchor="w", pady=_px((4, 0)))
        self._file_row(adv, "Sysmon log", self.sysmon_var,
                       lambda: self._browse_file(self.sysmon_var, [("Event log", "*.evtx"), ("All files", "*.*")]),
                       "Only if Sysmon was installed. It shows which program changed each file.")

        self._file_row(adv, "Earlier copy of the drive", self.snap_var, self._browse_snapshot,
                       "A mounted shadow copy lets ToolTrace check permission settings as they were earlier.")
        strow = ttk.Frame(adv, style="Setup.TFrame")
        strow.pack(fill="x", pady=_px((10, 0)))
        ttk.Label(strow, text="Copy taken at").pack(side="left")
        ttk.Entry(strow, textvariable=self.snap_time_var, width=22).pack(side="left", padx=_px(10))
        ttk.Label(adv, text="UTC, for example 2026-09-20 10:00Z", style="Muted.TLabel").pack(anchor="w", pady=_px((4, 0)))
        self.snapshots: list[tuple] = []      # copies added with "Add another copy"
        self.snap_list = ttk.Frame(adv, style="Setup.TFrame")
        self.snap_list.pack(fill="x")
        ttk.Button(adv, text="Add another copy", command=self._add_snapshot).pack(anchor="w", pady=_px((8, 0)))

        ttk.Label(col, text="Applications", style="Section.TLabel").pack(anchor="w", pady=_px((20, 6)))
        self.app_vars = {}
        for key in APP_GROUPS:
            v = tk.BooleanVar(value=True)
            self.app_vars[key] = v
            ttk.Checkbutton(col, text=GROUP_LABELS.get(key, key), variable=v).pack(anchor="w", pady=_px(2))

        ttk.Label(col, text="Report", style="Section.TLabel").pack(anchor="w", pady=_px((20, 0)))
        self._file_row(col, "Save report to", self.out_var, self._browse_out)
        report_row = ttk.Frame(col, style="Setup.TFrame")
        report_row.pack(anchor="w", pady=_px((8, 0)))
        self.save_btn = ttk.Button(report_row, text="Save report", command=self._save_report, state="disabled")
        self.save_btn.pack(side="left")
        self.open_btn = ttk.Button(report_row, text="Open report", command=self._open_report, state="disabled")
        self.open_btn.pack(side="left", padx=_px(8))

        actions = ttk.Frame(fixed, style="Setup.TFrame")
        actions.pack(fill="x", pady=_px((16, 0)))
        self.analyze_btn = ttk.Button(actions, text="Analyze", style="Primary.TButton", command=self._analyze,
                                      default="active")
        self.analyze_btn.pack(side="left")
        self.locate_btn = ttk.Button(actions, text="Find artifacts", command=self._locate)
        self.locate_btn.pack(side="left", padx=_px(8))
        self.progress = ttk.Progressbar(fixed, mode="indeterminate", length=_px(320))
        self.status = ttk.Label(fixed, text="Choose the evidence, then select Analyze.", style="Muted.TLabel",
                                wraplength=_px(330))
        self.status.pack(anchor="w", pady=_px((12, 0)))
        return outer

    def _results_column(self, parent):
        col = ttk.Frame(parent, style="Setup.TFrame")
        col.rowconfigure(1, weight=1)
        col.columnconfigure(0, weight=1)

        strip = ttk.Frame(col, style="Panel.TFrame", padding=_px((16, 10)))
        strip.grid(row=0, column=0, sticky="ew", pady=_px((0, 12)))
        self.counters = {}
        for i, (key, caption) in enumerate([("calls", "Tool calls"), ("linked", "Linked to disk activity"),
                                            ("alerts", "Alerts"), ("warnings", "Warnings")]):
            f = ttk.Frame(strip, style="Panel.TFrame")
            f.grid(row=0, column=i, sticky="w", padx=(0, _px(40)))
            lbl = ttk.Label(f, text="-", style="Count.TLabel")
            lbl.pack(anchor="w")
            ttk.Label(f, text=caption, style="CountCaption.TLabel").pack(anchor="w")
            self.counters[key] = lbl

        pane = ttk.PanedWindow(col, orient="vertical")
        pane.grid(row=1, column=0, sticky="nsew")
        self.tabs = ttk.Notebook(pane)
        pane.add(self.tabs, weight=3)

        callsf = ttk.Frame(self.tabs, style="Panel.TFrame")
        bar = ttk.Frame(callsf, style="Panel.TFrame")
        bar.pack(fill="x", padx=_px(12), pady=_px((8, 4)))
        # The Claude app's own tools (task list, end-of-turn summary) are statements, not actions on files.
        self.hide_ui_var = tk.BooleanVar(value=True)
        self.hide_ui_check = ttk.Checkbutton(bar, text="Hide app UI calls", variable=self.hide_ui_var,
                                             command=self._fill_calls)
        self.hide_ui_check.pack(side="left")
        ttk.Label(bar, text="the Claude app's task list and summaries, which change no files",
                  style="Muted.TLabel").pack(side="left", padx=_px(10))
        self.calls_tree = self._tree(callsf, [("time", "Time (UTC)", 150), ("app", "App", 100),
                                              ("tool", "Tool", 85), ("target", "Target", 200),
                                              ("approval", "Approval", 140), ("result", "Result", 95),
                                              ("link", "Disk activity", 90)])
        self.calls_tree.master.pack(fill="both", expand=True)
        self.tabs.add(callsf, text="Tool calls")
        self.find_tree = self._tree(self.tabs, [("sev", "Severity", 80), ("time", "Time (UTC)", 160),
                                               ("msg", "Finding", 760)])
        self.tabs.add(self.find_tree.master, text="Findings")
        self.sess_tree = self._tree(self.tabs, [("kind", "Item", 110), ("app", "App", 120),
                                               ("detail", "Detail", 640), ("time", "Time (UTC)", 160)])
        self.tabs.add(self.sess_tree.master, text="Sessions and outputs")
        logf = ttk.Frame(self.tabs, style="Panel.TFrame")
        self.log = tk.Text(logf, wrap="none", relief="flat", font=("Consolas" if IS_WINDOWS
                                                                   else "DejaVu Sans Mono", 9))
        self.log.pack(fill="both", expand=True, padx=_px(12), pady=_px(10))
        self.tabs.add(logf, text="Log")

        for tree in (self.calls_tree, self.find_tree, self.sess_tree):
            tree.bind("<<TreeviewSelect>>", self._show_details)

        detf = ttk.Frame(pane, style="Panel.TFrame")
        self.details = tk.Text(detf, wrap="word", relief="flat", height=10,
                               font=_font(10), padx=_px(14), pady=_px(12))
        self.details.pack(fill="both", expand=True)
        self.details.tag_configure("h", font=_font(10, "bold"), spacing1=_px(4), spacing3=_px(2))
        self.details.configure(spacing3=_px(3))
        for tag in LEVELS + SEVERITIES:
            self.details.tag_configure(tag, font=_font(10, "bold"))
        self._set_details([("Select a row to see its evidence.", "muted")])
        pane.add(detf, weight=2)
        return col

    # Cells line up with the padded headings and end in "..." when the column is too narrow.
    # Tk's table has no cell padding or ellipsis, so the shown text is built here from the full text.
    CELL_INDENT, CELL_END = 10, 12  # pixels at 100%: before the text, after it

    def _text_w(self, text):
        """Width of text in the table font, summed from cached character widths."""
        font = str(ttk.Style().lookup("Treeview", "font")) or "TkDefaultFont"
        cache = self._char_w.setdefault(font, {})
        w = 0
        for ch in text:
            if ch not in cache:
                cache[ch] = int(self.root.tk.call("font", "measure", font, ch))
            w += cache[ch]
        return w

    def _fit_text(self, text, width):
        """Indent text and cut it to width pixels, ending in '...' when cut."""
        space = max(1, self._text_w(" "))
        indent = " " * max(1, round(_px(self.CELL_INDENT) / space))
        avail = width - len(indent) * space - _px(self.CELL_END)
        if self._text_w(text) <= avail:
            return indent + text
        avail -= self._text_w("...")
        used, cut = 0, 0
        for ch in text:
            used += self._text_w(ch)
            if used > avail:
                break
            cut += 1
        return indent + text[:cut].rstrip() + "..."

    def _add_row(self, tree, values, **kw):
        values = tuple("" if v is None else str(v) for v in values)
        iid = tree.insert("", "end", **kw)
        self._cells[str(tree)][iid] = [values, None]
        self._render_rows(tree, [iid])
        return iid

    def _queue_render(self, tree):
        key = str(tree)
        if key not in self._render_queued:
            self._render_queued.add(key)

            def run():
                self._render_queued.discard(key)
                self._render_rows(tree)
            self.root.after_idle(run)

    def _render_rows(self, tree, iids=None):
        cells = self._cells.get(str(tree), {})
        widths = [tree.column(c, "width") for c in tree["columns"]]
        for iid in (cells if iids is None else iids):
            full, shown = cells[iid]
            new = tuple(self._fit_text(v, w) for v, w in zip(full, widths))
            if new != shown:
                tree.item(iid, values=new)
                cells[iid][1] = new

    def _tree(self, parent, columns):
        frame = ttk.Frame(parent, style="Panel.TFrame")
        tree = ttk.Treeview(frame, columns=[c for c, _, _ in columns], show="headings", selectmode="browse")
        for cid, title, width in columns:
            tree.heading(cid, text=title, anchor="w")
            tree.column(cid, width=_px(width), minwidth=_px(40), anchor="w", stretch=False)
        base = {cid: _px(width) for cid, _, width in columns}
        wide = next(c for c in base if c in ("target", "msg", "detail"))

        def _fit(event):
            # Fit the columns to the table: spare room goes to the wide text column, and when there is
            # too little room, every column shrinks in proportion so none is pushed out of view.
            avail, total = event.width - _px(4), sum(base.values())
            if avail >= total:
                widths = {**base, wide: base[wide] + avail - total}
            else:
                widths = {c: max(_px(40), int(w * avail / total)) for c, w in base.items()}
            for c, w in widths.items():
                tree.column(c, width=w)
            self._render_rows(tree)
        tree.bind("<Configure>", _fit, add="+")
        # While a column edge is dragged, refit after Tk's own handler has set the new width.
        tree.bind("<B1-Motion>", lambda e: self._queue_render(tree), add="+")
        tree.bind("<ButtonRelease-1>", lambda e: self._queue_render(tree), add="+")
        self._cells[str(tree)] = {}
        ys = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=_autohide(
            ys, lambda: ys.pack(side="right", fill="y", before=tree), ys.pack_forget))
        ys.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    # --------------------------------------------------------------- browsing
    def _browse_root(self):
        d = filedialog.askdirectory(title="Choose the drive or collection folder")
        if d:
            self.root_var.set(d)

    def _browse_file(self, var, types):
        f = filedialog.askopenfilename(title="Choose file", filetypes=types)
        if f:
            var.set(f)

    def _browse_snapshot(self):
        d = filedialog.askdirectory(title="Choose the mounted shadow copy or earlier collection")
        if d:
            self.snap_var.set(d)

    def _read_snapshot(self):
        """The earlier copy in the fields: (time, label, folder), None if the fields are empty, or False
        after warning that they are incomplete."""
        snap = self.snap_var.get().strip()
        if not snap:
            return None
        when = parse_timestamp(self.snap_time_var.get().strip().replace("Z", "+00:00") or None)
        if not Path(snap).is_dir() or when is None:
            messagebox.showwarning("ToolTrace", "For the earlier copy, choose a folder that exists and give "
                                                "the time it was taken, for example 2026-09-20 10:00Z.")
            return False
        return when, Path(snap).name, snap

    def _add_snapshot(self):
        snap = self._read_snapshot()
        if not snap:
            return
        self.snapshots.append(snap)
        self.snap_var.set("")
        self.snap_time_var.set("")
        self._show_snapshots()

    def _remove_snapshot(self, index):
        del self.snapshots[index]
        self._show_snapshots()

    def _show_snapshots(self):
        for w in self.snap_list.winfo_children():
            w.destroy()
        for i, (when, label, _folder) in enumerate(self.snapshots):
            row = ttk.Frame(self.snap_list, style="Setup.TFrame")
            row.pack(fill="x", pady=_px((6, 0)))
            ttk.Label(row, text=f"{label}, taken {iso(when)}", style="Muted.TLabel").pack(side="left")
            ttk.Button(row, text="Remove", width=8,
                       command=lambda i=i: self._remove_snapshot(i)).pack(side="right")

    def _browse_out(self):
        d = filedialog.askdirectory(title="Choose where to save the report")
        if d:
            self.out_var.set(d)

    # ------------------------------------------------------------------ actions
    def _selected_apps(self):
        return [k for k, v in self.app_vars.items() if v.get()]

    def _busy(self, message):
        self.status.configure(text=message)
        self.progress.pack(fill="x", pady=_px((12, 0)), before=self.status)
        self.progress.start(12)
        for b in (self.analyze_btn, self.locate_btn, self.save_btn):
            b.configure(state="disabled")

    def _idle(self, message):
        self.status.configure(text=message)
        self.progress.stop()
        self.progress.pack_forget()
        for b in (self.analyze_btn, self.locate_btn):
            b.configure(state="normal")
        self.save_btn.configure(state="normal" if self.case is not None else "disabled")

    def _run_in_background(self, label, fn, done):
        self._busy(label)

        def worker():
            try:
                self.jobs.put((done, fn(), None))
            except Exception as e:  # shown to the user, with detail in the log
                self.jobs.put((done, None, (e, traceback.format_exc())))
        threading.Thread(target=worker, daemon=True).start()

    def _poll(self):
        try:
            while True:
                done, result, error = self.jobs.get_nowait()
                done(result, error)
        except queue.Empty:
            pass
        self.root.after(150, self._poll)

    def _check_root(self):
        root = self.root_var.get().strip()
        if not root or not Path(root).is_dir():
            messagebox.showwarning("ToolTrace", "Choose a drive or folder that exists, for example C:\\.")
            return None
        return root

    def _locate(self):
        root = self._check_root()
        if not root:
            return
        apps_sel = self._selected_apps()

        def job():
            ev = Evidence(root)
            return ev, collect_apps(ev, apps_sel)

        def done(result, error):
            if error:
                return self._fail("Finding artifacts failed", error)
            ev, apps = result
            from .cli import format_locate
            self._write_log(format_locate(ev, apps))
            self.tabs.select(3)
            found = [APP_LABELS.get(r.app, r.app) for r in apps if r.installed]
            self._idle("Found: " + (", ".join(found) if found else "no supported applications") + ".")
        self._run_in_background("Looking for application artifacts...", job, done)

    def _analyze(self):
        root = self._check_root()
        if not root:
            return
        usn = self.usn_var.get().strip()
        sysmon = self.sysmon_var.get().strip()
        for p, what in ((usn, "change journal export"), (sysmon, "Sysmon log")):
            if p and not Path(p).is_file():
                messagebox.showwarning("ToolTrace", f"The {what} was not found:\n{p}")
                return
        tz = _tz_value(self.tz_var.get())
        try:
            parse_tz(tz)
        except ValueError as e:
            messagebox.showwarning("ToolTrace", f"Journal time zone: {e}")
            return
        kind = journal_kind(usn) if usn else None
        if usn and kind is None:
            messagebox.showwarning("ToolTrace", "The change journal export is not one ToolTrace reads. Choose the "
                                                "CSV from fsutil or MFTECmd, or the raw $J stream.\n\n" + usn)
            return
        inputs = HostInputs(fsutil_usn=[usn] if kind == "fsutil" else [], mftecmd_j=[usn] if kind == "mftecmd" else [],
                            usn_j=[usn] if kind == "usn" else [], sysmon=[sysmon] if sysmon else [], tz=tz)
        current = self._read_snapshot()
        if current is False:
            return
        snapshots = list(self.snapshots) + ([current] if current else [])
        apps_sel = self._selected_apps()

        def job():
            return run(root, inputs, apps_sel, snapshots, Settings())

        def done(result, error):
            if error:
                return self._fail("Analysis failed", error)
            self.case = result
            self.report_path = None
            self._fill_results()
            self.open_btn.configure(state="disabled")
            self._idle("Done. Select Save report to write the report.")
        note = " Reading the change journal can take a minute." if usn else ""
        self._run_in_background("Analyzing." + note, job, done)

    def _save_report(self):
        if self.case is None:
            return
        case, out = self.case, self.out_var.get().strip() or _default_report_dir()

        def job():
            from .report import write_all
            return write_all(case, out)

        def done(paths, error):
            if error:
                return self._fail("Saving the report failed", error)
            self.report_path = paths["html"]
            self.open_btn.configure(state="normal")
            self._idle(f"Report saved to {Path(paths['html']).parent}")
        self._run_in_background("Saving the report.", job, done)

    def _open_report(self):
        if self.report_path:
            webbrowser.open(Path(self.report_path).resolve().as_uri())

    def _export_journal(self):
        if not IS_WINDOWS:
            messagebox.showinfo("ToolTrace", "Exporting the journal is only available on Windows.")
            return
        if not _is_admin():
            if messagebox.askyesno("Administrator rights needed",
                                   "Exporting the change journal needs administrator rights.\n\n"
                                   "Restart ToolTrace as administrator?"):
                self._relaunch_as_admin()
            return
        drive = (Path(self.root_var.get() or "C:\\").drive or "C:")
        target = Path(self.out_var.get()).parent / f"usn_{drive.rstrip(':')}_{datetime.now():%Y%m%d_%H%M%S}.csv"

        def job():
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "wb") as f:
                r = subprocess.run(["fsutil", "usn", "readjournal", drive, "csv"], stdout=f,
                                   stderr=subprocess.PIPE, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode != 0:
                raise RuntimeError(r.stderr.decode(errors="replace").strip() or "fsutil failed")
            return target

        def done(result, error):
            if error:
                return self._fail("Journal export failed", error)
            self.usn_var.set(str(result))
            self.tz_var.set(_tz_choices()[0])
            self._idle(f"Journal exported to {result}")
        self._run_in_background(f"Exporting the change journal of {drive}...", job, done)

    def _relaunch_as_admin(self):
        import ctypes
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, ""
        else:
            exe, params = sys.executable, "-m tooltrace.gui"
        ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        self.root.destroy()

    def _fail(self, title, error):
        exc, tb = error
        self._write_log(tb)
        self._idle(f"{title}: {exc}")
        messagebox.showerror("ToolTrace", f"{title}.\n\n{exc}\n\nDetails are in the Log tab.")

    # ------------------------------------------------------------------ results
    def _write_log(self, text):
        self.log.delete("1.0", "end")
        self.log.insert("end", text)

    def _fill_results(self):
        case = self.case
        for tree in (self.calls_tree, self.find_tree, self.sess_tree):
            tree.delete(*tree.get_children())
            self._cells[str(tree)].clear()
        self.row_data.clear()
        links = {}
        for l in case.links:
            links.setdefault(l.tool_call_id, []).append(l)
        self._fill_calls()
        for f in case.findings:
            iid = self._add_row(self.find_tree, (f.severity, (iso(f.timestamp) or "")[:19].replace("T", " "),
                                                          f.message), tags=(f.severity,))
            self.row_data[(str(self.find_tree), iid)] = ("finding", f)
        for r in case.apps:
            for s in r.sessions:
                perm = f", permission {s['permission_mode']}" if s.get("permission_mode") else ""
                iid = self._add_row(self.sess_tree, (
                    "Session", APP_SHORT.get(r.app, r.app),
                    f"{s['id']} ({s['mode']}{perm}) folders {', '.join(s['folders'])}",
                    (iso(s.get("registry_modified")) or "")[:19].replace("T", " ")))
                self.row_data[(str(self.sess_tree), iid)] = ("session", r.app, s)
            for t in r.trusted_folders:
                iid = self._add_row(self.sess_tree, ("Trusted folder", APP_SHORT.get(r.app, r.app),
                                                              t["path"], ""))
                self.row_data[(str(self.sess_tree), iid)] = ("trusted", r.app, t)
            for o in r.outputs:
                iid = self._add_row(self.sess_tree, ("Output file", APP_SHORT.get(r.app, r.app),
                                                              f"{o['path']} ({o['size']} bytes)",
                                                              (iso(o["modified"]) or "")[:19].replace("T", " ")))
                self.row_data[(str(self.sess_tree), iid)] = ("output", r.app, o)
        sev = [f.severity for f in case.findings]
        self.counters["calls"].configure(text=str(len(case.calls)))
        self.counters["linked"].configure(text=str(len(links)))
        self.counters["alerts"].configure(text=str(sev.count("alert")))
        self._color_alert_counter()
        self.counters["warnings"].configure(text=str(sev.count("warning")))
        from .apps.versions import summary
        lines = [f"Evidence: {case.root}", f"Host events loaded: {len(case.events)}", "", "Application versions:"]
        lines += [f"  {r.app}: {summary(r)}" for r in case.apps if r.installed]
        lines += [""]
        lines += [f"  {k}: {v} events" for k, v in case.host_sources.items()]
        lines += ["", "Files read (SHA-256):"] + [f"  {m.sha256}  {m.path}" for m in case.manifest]
        self._write_log("\n".join(lines))
        self.tabs.select(0)
        first = self.calls_tree.get_children()
        if first:
            self.calls_tree.selection_set(first[0])

    def _fill_calls(self):
        """Fill the Tool calls table, leaving out the Claude app's own UI calls when the box is ticked."""
        tree = self.calls_tree
        tree.delete(*tree.get_children())
        self._cells[str(tree)].clear()
        for key in [k for k in self.row_data if k[0] == str(tree)]:
            del self.row_data[key]
        case = self.case
        if case is None:
            return
        links = {}
        for l in case.links:
            links.setdefault(l.tool_call_id, []).append(l)
        appr = {a.tool_call_id: a for a in case.approvals}
        hide = self.hide_ui_var.get()
        n_ui = sum(1 for c in case.calls if is_app_ui_call(c))
        self.hide_ui_check.configure(text=f"Hide app UI calls ({n_ui})")
        for c in case.calls:
            ui = is_app_ui_call(c)
            if ui and hide:
                continue
            ls = sorted(links.get(c.id, []), key=lambda l: -l.score)
            best = ls[0] if ls else None
            a = appr.get(c.id)
            link_text = f"{best.level} ({best.score:.2f})" if best else "none"
            target = _target(c.arguments) or ("app window only, changes no files" if ui else "")
            iid = self._add_row(tree, (
                (iso(c.timestamp) or "")[:19].replace("T", " "), APP_SHORT.get(c.app, c.app),
                c.tool, target, APPROVAL_LABELS.get(a.label, a.label) if a else "",
                _result_label(c), link_text),
                tags=(("failed",) if c.is_error else ()) + (() if best else ("unlinked",)))
            self.row_data[(str(tree), iid)] = ("call", c, ls, a)

    def _set_details(self, parts):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        for text, tag in parts:
            self.details.insert("end", text, tag)
        self.details.configure(state="disabled")

    def _show_details(self, event):
        tree = event.widget
        sel = tree.selection()
        key = (str(tree), sel[0]) if sel else None
        if key not in self.row_data:
            return
        data = self.row_data[key]
        p = []
        if data[0] == "call":
            _, c, links, a = data
            p += [(f"{APP_LABELS.get(c.app, c.app)}  {c.server + '.' if c.server else ''}{c.tool}\n", "h"),
                  (f"Requested {iso(c.timestamp)}", ""),
                  (f", finished {iso(c.result_timestamp)}" if c.result_timestamp else "", ""),
                  (f"\nRecorded in {c.source} (line {c.source_offset})\n\n", "muted")]
            if is_app_ui_call(c):
                p.append(("A tool of the Claude app itself: it updates the task list or end-of-turn summary in the "
                          "app's window and changes no files. Its text is the agent's own account of its work, "
                          "which the disk evidence can confirm or contradict.\n\n", "muted"))
            for k, v in c.arguments.items():
                sv = str(v)
                p.append((f"{k}: {sv if len(sv) < 300 else sv[:297] + '...'}\n", ""))
            if a:
                p += [("\nApproval\n", "h"), (f"{APPROVAL_LABELS.get(a.label, a.label)}.\n", "")]
                p += [(f"{s}\n", "muted") for s in _sentences(a.basis)]
                p.append((f"Confidence: {a.confidence}\n", "muted"))
            p.append(("\nResult\n", "h"))
            label = _result_label(c)
            p.append((f"{label}.\n", "warning" if c.is_error else ""))
            if c.is_error and a and a.label != "undetermined":
                p.append(("The approval above only let the command start; it then failed, so it may have "
                          "changed nothing.\n", "muted"))
            if c.result:
                out = c.result if len(c.result) < 1000 else c.result[:997] + "..."
                p.append((f"{out.rstrip()}\n", "muted"))
            p.append(("\nDisk activity\n", "h"))
            if not links:
                from .consistency import journal_coverage, no_effect_reason
                if getattr(self, "_coverage_case", None) is not self.case:
                    self._coverage_case, self._coverage = self.case, journal_coverage(self.case.events)
                p.append((no_effect_reason(c, self._coverage) + "\n", "muted"))
            events = {e.id: e for e in self.case.events} if links else {}
            for l in links:
                e = events.get(l.event_id)
                p.append((f"{l.level} {l.score:.2f}  ", l.level))
                p.append((f"{e.kind} {e.path or e.name} at {iso(e.timestamp)}\n" if e else f"{l.event_id}\n", ""))
                sig = ", ".join(f"{k} {v}" for k, v in l.signals.items())
                p.append((f"    signals: {sig}" + "".join(f"\n    {n}" for n in l.notes) + "\n", "muted"))
        elif data[0] == "finding":
            f = data[1]
            p += [(f"{f.severity}  ", f.severity), (f"{f.kind.replace('_', ' ')}\n", "h"), (f"{f.message}\n\n", ""),
                  ("Evidence: " + ", ".join(f.evidence + f.related) + "\n", "muted")]
        else:
            kind, app, item = data
            p.append((f"{kind.capitalize()} ({APP_LABELS.get(app, app)})\n", "h"))
            for k, v in item.items():
                p.append((f"{k}: {iso(v) if isinstance(v, datetime) else v}\n", ""))
        self._set_details(p)


def main() -> int:
    _enable_dpi_awareness()
    root = tk.Tk()
    _apply_scaling(root)
    ToolTraceApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
