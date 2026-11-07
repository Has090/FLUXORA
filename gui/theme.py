"""Colours and the Qt style sheet (same light slate / cobalt look as the original design)."""

BG = "#F8FAFC"
SURFACE = "#FFFFFF"
BORDER = "#E2E8F0"
TEXT = "#0F172A"
TEXT_2 = "#475569"
MUTED = "#64748B"
PRIMARY = "#2563EB"
PRIMARY_DARK = "#1D4ED8"
PRIMARY_SOFT = "#EFF6FF"
GREEN = "#15803D"
GREEN_BG = "#DCFCE7"
RED = "#B91C1C"
RED_BG = "#FEE2E2"
AMBER = "#B45309"
AMBER_BG = "#FEF3C7"
AMBER_PLOT = "#F59E0B"

MONO_FONT = '"Consolas", "JetBrains Mono", "DejaVu Sans Mono", "Courier New", monospace'
UI_FONT = '"Segoe UI", "Inter", "Helvetica Neue", "Noto Sans", Arial, sans-serif'

STYLESHEET = f"""
* {{
    font-family: {UI_FONT};
    font-size: 10pt;
    color: {TEXT};
}}
QMainWindow, QDialog, QScrollArea, QWidget#page {{
    background: {BG};
}}
QScrollArea {{ border: none; }}

QFrame#card {{
    background: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 12px;
}}
QFrame#card QLabel {{ background: transparent; }}
QFrame#inner {{
    background: {BG};
    border: 1px solid {BORDER};
    border-radius: 8px;
}}
QFrame#inner QLabel {{ background: transparent; }}

QLabel#h1 {{ font-size: 15pt; font-weight: 700; }}
QLabel#h2 {{ font-size: 12pt; font-weight: 700; }}
QLabel#muted {{ color: {TEXT_2}; }}
QLabel#caption {{ color: {MUTED}; font-size: 9pt; }}
QLabel#label {{
    color: {MUTED}; font-size: 8pt; font-weight: 700;
}}
QLabel#chip {{
    color: {PRIMARY}; background: {PRIMARY_SOFT};
    border-radius: 10px; padding: 3px 10px; font-size: 8pt; font-weight: 700;
}}
QLabel#badge {{
    border-radius: 10px; padding: 2px 10px; font-size: 8pt; font-weight: 700;
}}
QLabel#badge[kind="pass"] {{ background: {GREEN_BG}; color: {GREEN}; }}
QLabel#badge[kind="fail"] {{ background: {RED_BG}; color: {RED}; }}
QLabel#badge[kind="warn"] {{ background: {AMBER_BG}; color: {AMBER}; }}
QLabel#badge[kind="neutral"] {{ background: {BORDER}; color: {TEXT_2}; }}

QFrame#banner {{ border-radius: 10px; border: 1px solid {BORDER}; }}
QFrame#banner[kind="ok"] {{ background: {GREEN_BG}; border-color: #86EFAC; }}
QFrame#banner[kind="bad"] {{ background: {RED_BG}; border-color: #FCA5A5; }}
QFrame#banner[kind="warn"] {{ background: {AMBER_BG}; border-color: #FCD34D; }}
QFrame#banner[kind="info"] {{ background: {PRIMARY_SOFT}; border-color: #BFDBFE; }}
QFrame#banner QLabel {{ background: transparent; font-weight: 600; }}
QFrame#banner[kind="ok"] QLabel {{ color: {GREEN}; }}
QFrame#banner[kind="bad"] QLabel {{ color: {RED}; }}
QFrame#banner[kind="warn"] QLabel {{ color: {AMBER}; }}
QFrame#banner[kind="info"] QLabel {{ color: {PRIMARY_DARK}; }}

QPushButton {{
    background: {SURFACE}; border: 1px solid #CBD5E1; border-radius: 8px;
    padding: 7px 16px; font-weight: 600;
}}
QPushButton:hover {{ background: {PRIMARY_SOFT}; border-color: {PRIMARY}; }}
QPushButton:pressed {{ background: #DBEAFE; }}
QPushButton:disabled {{ color: #94A3B8; background: #F1F5F9; border-color: {BORDER}; }}
QPushButton#primary {{
    background: {PRIMARY}; color: white; border: 1px solid {PRIMARY};
    padding: 9px 22px;
}}
QPushButton#primary:hover {{ background: {PRIMARY_DARK}; border-color: {PRIMARY_DARK}; }}
QPushButton#primary:disabled {{ background: #BFDBFE; border-color: #BFDBFE; color: white; }}
QPushButton#danger {{
    background: #DC2626; color: white; border: 1px solid #DC2626; padding: 9px 22px;
}}
QPushButton#danger:hover {{ background: #B91C1C; border-color: #B91C1C; }}
QPushButton#danger:disabled {{ background: #FCA5A5; border-color: #FCA5A5; color: white; }}
QPushButton#small {{ padding: 4px 10px; font-size: 9pt; }}

QTabWidget::pane {{ border: none; background: {BG}; top: 0px; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{
    background: {SURFACE}; color: {TEXT_2}; border: 1px solid {BORDER};
    padding: 10px 22px; margin-right: 6px; border-radius: 9px; font-weight: 600;
}}
QTabBar::tab:selected {{ background: {PRIMARY}; color: white; border-color: {PRIMARY}; }}
QTabBar::tab:hover:!selected {{ background: {PRIMARY_SOFT}; }}

QTableWidget {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px;
    gridline-color: {BORDER}; selection-background-color: {PRIMARY_SOFT};
    selection-color: {TEXT}; alternate-background-color: {BG};
}}
QHeaderView::section {{
    background: {BG}; color: {MUTED}; border: none; border-bottom: 1px solid {BORDER};
    padding: 7px 8px; font-weight: 700; font-size: 8pt;
}}

QLineEdit {{
    background: {SURFACE}; border: 1px solid #CBD5E1; border-radius: 7px; padding: 5px 8px;
    selection-background-color: {PRIMARY};
}}
QLineEdit:focus {{ border-color: {PRIMARY}; }}
QLineEdit[mono="true"] {{
    font-family: {MONO_FONT}; font-size: 9pt; background: {SURFACE};
}}
QLineEdit:read-only {{ background: {SURFACE}; }}

QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator {{ width: 17px; height: 17px; }}

QProgressBar {{
    background: {BORDER}; border: none; border-radius: 5px; height: 10px; text-align: center;
    font-size: 8pt; color: transparent;
}}
QProgressBar::chunk {{ background: {PRIMARY}; border-radius: 5px; }}

QStatusBar {{ background: {SURFACE}; border-top: 1px solid {BORDER}; color: {TEXT_2}; }}
QMenuBar {{ background: {SURFACE}; border-bottom: 1px solid {BORDER}; }}
QMenuBar::item {{ padding: 6px 12px; background: transparent; }}
QMenuBar::item:selected {{ background: {PRIMARY_SOFT}; }}
QMenu {{ background: {SURFACE}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 6px 24px; border-radius: 4px; }}
QMenu::item:selected {{ background: {PRIMARY_SOFT}; color: {TEXT}; }}
QToolTip {{ background: {TEXT}; color: white; border: none; padding: 5px; }}
"""
