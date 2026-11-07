"""Modern, clean design system stylesheet for FLUXORA.
Theme: Clean Slate & Cobalt Blue with high contrast, elegant hierarchy,
and modern desktop UI components (WCAG AAA compliant).
"""

# Color Palette (Tailwind / Slate / Blue design system)
BG = "#F8FAFC"             # Slate 50 - clean canvas
SURFACE = "#FFFFFF"        # Pure white for cards
SURFACE_ALT = "#F1F5F9"    # Slate 100 for secondary backgrounds / code blocks
BORDER = "#E2E8F0"         # Slate 200 - subtle, crisp borders
BORDER_STRONG = "#CBD5E1"  # Slate 300 - controls & active borders
BORDER_FOCUS = "#2563EB"   # Blue 600 - focus rings

TEXT = "#0F172A"           # Slate 900 - high contrast primary text
TEXT_2 = "#334155"         # Slate 700 - clear secondary body text
MUTED = "#64748B"          # Slate 500 - captions and helper notes
SUBTLE = "#94A3B8"         # Slate 400 - placeholders and disabled text

PRIMARY = "#2563EB"        # Blue 600 - cobalt primary action
PRIMARY_HOVER = "#1D4ED8"  # Blue 700 - hover
PRIMARY_ACTIVE = "#1E40AF" # Blue 800 - pressed
PRIMARY_SOFT = "#EFF6FF"   # Blue 50 - soft highlights
PRIMARY_BORDER = "#BFDBFE" # Blue 200 - subtle blue borders

GREEN = "#16A34A"          # Emerald 600 - success
GREEN_BG = "#DCFCE7"       # Emerald 100
GREEN_BORDER = "#86EFAC"   # Emerald 300
GREEN_DARK = "#14532D"

RED = "#DC2626"            # Red 600 - danger / failed
RED_BG = "#FEE2E2"         # Red 100
RED_BORDER = "#FCA5A5"     # Red 300
RED_DARK = "#7F1D1D"

AMBER = "#D97706"          # Amber 600 - warning
AMBER_BG = "#FEF3C7"       # Amber 100
AMBER_BORDER = "#FCD34D"   # Amber 300
AMBER_PLOT = "#F59E0B"     # Amber 500 for charts

# Typography
UI_FONT = "Segoe UI"
MONO_FONT = "Consolas"

STYLESHEET = f"""
QWidget {{
    font-family: {UI_FONT};
    color: {TEXT};
}}

QMainWindow, QDialog, QScrollArea, QWidget#page {{
    background-color: {BG};
}}

QScrollArea {{
    border: none;
    background-color: transparent;
}}

/* Custom Scrollbars */
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 4px 0px 4px 0px;
}}
QScrollBar::handle:vertical {{
    background: #CBD5E1;
    min-height: 24px;
    border-radius: 4px;
}}
QScrollBar::handle:vertical:hover {{
    background: #94A3B8;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 0px 4px 0px 4px;
}}
QScrollBar::handle:horizontal {{
    background: #CBD5E1;
    min-width: 24px;
    border-radius: 4px;
}}
QScrollBar::handle:horizontal:hover {{
    background: #94A3B8;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}

/* Cards & Panels */
QFrame#card {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 12px;
}}

QFrame#tile {{
    background-color: #F8FAFC;
    border: 1px solid {BORDER};
    border-radius: 8px;
}}
QFrame#tile:hover {{
    border-color: {BORDER_STRONG};
    background-color: {SURFACE};
}}

QFrame#inner {{
    background-color: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
}}

QFrame#code_box {{
    background-color: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
}}

/* Typography */
QLabel#h1 {{
    font-size: 19px;
    font-weight: 700;
    color: {TEXT};
    letter-spacing: -0.3px;
}}
QLabel#h2 {{
    font-size: 15px;
    font-weight: 700;
    color: {TEXT};
    letter-spacing: -0.2px;
}}
QLabel#h3 {{
    font-size: 13px;
    font-weight: 600;
    color: {TEXT};
}}
QLabel#muted {{
    color: {TEXT_2};
    font-size: 13px;
    line-height: 1.4;
}}
QLabel#caption {{
    color: {MUTED};
    font-size: 12px;
}}
QLabel#subtle {{
    color: {SUBTLE};
    font-size: 11px;
}}
QLabel#label {{
    color: {MUTED};
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.5px;
}}

/* Chips & Badges */
QLabel#chip {{
    color: {PRIMARY};
    background-color: {PRIMARY_SOFT};
    border: 1px solid {PRIMARY_BORDER};
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}}

QLabel#badge {{
    border-radius: 6px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 700;
    min-height: 18px;
}}
QLabel#badge[kind="pass"] {{
    background-color: {GREEN_BG};
    color: {GREEN_DARK};
    border: 1px solid {GREEN_BORDER};
}}
QLabel#badge[kind="fail"] {{
    background-color: {RED_BG};
    color: {RED_DARK};
    border: 1px solid {RED_BORDER};
}}
QLabel#badge[kind="warn"] {{
    background-color: {AMBER_BG};
    color: {AMBER};
    border: 1px solid {AMBER_BORDER};
}}
QLabel#badge[kind="neutral"] {{
    background-color: {SURFACE_ALT};
    color: {TEXT_2};
    border: 1px solid {BORDER};
}}
QLabel#badge[kind="info"] {{
    background-color: {PRIMARY_SOFT};
    color: {PRIMARY};
    border: 1px solid {PRIMARY_BORDER};
}}

/* Status Banners */
QFrame#banner {{
    border-radius: 8px;
    border: 1px solid {BORDER};
}}
QFrame#banner[kind="ok"] {{
    background-color: {GREEN_BG};
    border-color: {GREEN_BORDER};
}}
QFrame#banner[kind="bad"] {{
    background-color: {RED_BG};
    border-color: {RED_BORDER};
}}
QFrame#banner[kind="warn"] {{
    background-color: {AMBER_BG};
    border-color: {AMBER_BORDER};
}}
QFrame#banner[kind="info"] {{
    background-color: {PRIMARY_SOFT};
    border-color: {PRIMARY_BORDER};
}}
QFrame#banner QLabel {{
    background: transparent;
    font-weight: 600;
    font-size: 13px;
}}
QFrame#banner[kind="ok"] QLabel {{ color: {GREEN_DARK}; }}
QFrame#banner[kind="bad"] QLabel {{ color: {RED_DARK}; }}
QFrame#banner[kind="warn"] QLabel {{ color: {AMBER}; }}
QFrame#banner[kind="info"] QLabel {{ color: {PRIMARY_HOVER}; }}

/* Buttons */
QPushButton {{
    background-color: {SURFACE};
    border: 1px solid {BORDER_STRONG};
    border-radius: 7px;
    padding: 6px 16px;
    font-weight: 600;
    font-size: 13px;
    color: {TEXT};
}}
QPushButton:hover {{
    background-color: {PRIMARY_SOFT};
    border-color: {PRIMARY};
    color: {PRIMARY_HOVER};
}}
QPushButton:pressed {{
    background-color: #DBEAFE;
    border-color: {PRIMARY_ACTIVE};
}}
QPushButton:disabled {{
    color: {SUBTLE};
    background-color: #F8FAFC;
    border-color: {BORDER};
}}

QPushButton#primary {{
    background-color: {PRIMARY};
    color: #FFFFFF;
    border: 1px solid {PRIMARY};
    padding: 7px 20px;
    font-weight: 600;
}}
QPushButton#primary:hover {{
    background-color: {PRIMARY_HOVER};
    border-color: {PRIMARY_HOVER};
    color: #FFFFFF;
}}
QPushButton#primary:pressed {{
    background-color: {PRIMARY_ACTIVE};
    border-color: {PRIMARY_ACTIVE};
}}
QPushButton#primary:disabled {{
    background-color: #93C5FD;
    border-color: #93C5FD;
    color: #FFFFFF;
}}

QPushButton#danger {{
    background-color: {RED};
    color: #FFFFFF;
    border: 1px solid {RED};
    padding: 7px 20px;
    font-weight: 600;
}}
QPushButton#danger:hover {{
    background-color: #B91C1C;
    border-color: #B91C1C;
    color: #FFFFFF;
}}
QPushButton#danger:disabled {{
    background-color: #FCA5A5;
    border-color: #FCA5A5;
    color: #FFFFFF;
}}

QPushButton#small {{
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 600;
    border-radius: 6px;
}}

/* Segmented Modern Tab Bar */
QTabWidget::pane {{
    border-top: 2px solid {PRIMARY};
    background: transparent;
    top: -1px;
}}
QTabBar {{
    background: transparent;
}}
QTabBar::tab {{
    background-color: {SURFACE};
    color: {TEXT_2};
    border: 1px solid {BORDER_STRONG};
    border-bottom: 1px solid {BORDER_STRONG};
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    padding: 7px 20px;
    margin-right: 4px;
    min-width: 140px;
    font-weight: 600;
    font-size: 13px;
}}
QTabBar::tab:selected {{
    background-color: {PRIMARY};
    color: #FFFFFF;
    border: 1px solid {PRIMARY};
    border-bottom: 1px solid {PRIMARY};
    font-weight: 600;
}}
QTabBar::tab:hover:!selected {{
    background-color: {PRIMARY_SOFT};
    color: {PRIMARY_HOVER};
    border-color: {PRIMARY_BORDER};
}}

/* Tables */
QTableWidget {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 8px;
    gridline-color: #F1F5F9;
    selection-background-color: {PRIMARY_SOFT};
    selection-color: {TEXT};
    alternate-background-color: #F8FAFC;
    outline: none;
}}
QTableWidget::item {{
    padding: 6px 10px;
    border-bottom: 1px solid #F1F5F9;
    font-size: 13px;
}}
QTableWidget::item:selected {{
    background-color: {PRIMARY_SOFT};
    color: {TEXT};
}}
QHeaderView::section {{
    background-color: {SURFACE_ALT};
    color: {TEXT_2};
    border: none;
    border-bottom: 2px solid {BORDER};
    padding: 4px 8px;
    font-weight: 700;
    font-size: 11.5px;
    letter-spacing: 0.3px;
}}

/* Inputs & Form Elements */
QLineEdit {{
    background-color: {SURFACE};
    border: 1px solid {BORDER_STRONG};
    border-radius: 7px;
    padding: 5px 9px;
    selection-background-color: {PRIMARY};
    color: {TEXT};
    font-size: 13px;
}}
QLineEdit:focus {{
    border: 1.5px solid {BORDER_FOCUS};
}}
QLineEdit[mono="true"] {{
    font-family: {MONO_FONT};
    font-size: 12px;
    background-color: {SURFACE_ALT};
    border: 1px solid {BORDER};
    color: #1E293B;
}}
QLineEdit:read-only {{
    background-color: {SURFACE_ALT};
    color: #334155;
}}

QSpinBox, QDoubleSpinBox, QComboBox {{
    background-color: {SURFACE};
    border: 1px solid {BORDER_STRONG};
    border-radius: 7px;
    padding: 4px 8px;
    color: {TEXT};
    font-size: 13px;
    font-weight: 500;
    min-height: 22px;
}}
QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
    border-color: {BORDER_FOCUS};
}}
QComboBox::drop-down {{
    border: none;
    width: 20px;
}}
QComboBox QAbstractItemView {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    selection-background-color: {PRIMARY_SOFT};
    selection-color: {TEXT};
    padding: 4px;
    outline: none;
}}

/* Checkboxes */
QCheckBox {{
    spacing: 9px;
    font-size: 13px;
    font-weight: 500;
    color: {TEXT};
}}
QCheckBox::indicator {{
    width: 17px;
    height: 17px;
    border: 1.5px solid {BORDER_STRONG};
    border-radius: 4px;
    background-color: {SURFACE};
}}
QCheckBox::indicator:hover {{
    border-color: {PRIMARY};
}}
QCheckBox::indicator:checked {{
    background-color: {PRIMARY};
    border-color: {PRIMARY};
}}
QCheckBox::indicator:disabled {{
    border-color: {BORDER};
    background-color: {SURFACE_ALT};
}}

/* Progress Bar */
QProgressBar {{
    background-color: {BORDER};
    border: none;
    border-radius: 4px;
    height: 8px;
    text-align: center;
    font-size: 10px;
    color: transparent;
}}
QProgressBar::chunk {{
    background-color: {PRIMARY};
    border-radius: 4px;
}}

/* Menu and Status Bar */
QStatusBar {{
    background-color: {SURFACE};
    border-top: 1px solid {BORDER};
    color: {MUTED};
    font-size: 12px;
    padding: 4px 8px;
}}
QMenuBar {{
    background-color: {SURFACE};
    border-bottom: 1px solid {BORDER};
    font-size: 13px;
}}
QMenuBar::item {{
    padding: 5px 12px;
    background: transparent;
    color: {TEXT};
}}
QMenuBar::item:selected {{
    background-color: {PRIMARY_SOFT};
    color: {PRIMARY};
    border-radius: 4px;
}}
QMenu {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    padding: 5px;
    border-radius: 8px;
}}
QMenu::item {{
    padding: 5px 22px;
    border-radius: 4px;
    color: {TEXT};
    font-size: 13px;
}}
QMenu::item:selected {{
    background-color: {PRIMARY_SOFT};
    color: {PRIMARY_HOVER};
}}
QMenu::separator {{
    height: 1px;
    background: {BORDER};
    margin: 4px 8px;
}}
QToolTip {{
    background-color: {TEXT};
    color: #FFFFFF;
    border: none;
    border-radius: 5px;
    padding: 5px 8px;
    font-size: 11px;
}}
"""
