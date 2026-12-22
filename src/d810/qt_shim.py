"""
Qt Compatibility Shim for PyQt5 and PySide6

This module provides a compatibility layer between PyQt5 (Qt5) and PySide6 (Qt6),
similar to Python's 'six' module. It automatically detects and imports the
appropriate Qt binding and provides a unified API.

Inspired by Python's six module (https://github.com/benjaminp/six).

Usage:
    from qt_shim import Qt, QApplication, QWidget, QT5, QT6, QT_VERSION, QT_BINDING

    # Use Qt enums and classes normally
    widget = QWidget()
    widget.setWindowTitle("Test")

    # Check version using boolean constants (similar to six.PY2, six.PY3)
    if QT6:
        # Qt6-specific code
        pass

    # Or check version number
    if QT_VERSION == 6:
        # Qt6-specific code
        pass

    # Or check binding name
    if QT_BINDING == "PySide6":
        # PySide6-specific code
        pass
"""

from __future__ import annotations

import sys

from d810.core.typing import Any, Literal


def _is_ida_gui_available() -> bool:
    """Check if we're running in IDA GUI mode where Qt is available.

    Returns True if:
    - Running inside IDA Pro GUI (ida64/ida32, not idat64/idat32)
    - Qt bindings should be importable

    Returns False if:
    - Running in headless IDA (idat64/idat32)
    - Running via idalib/idapro module
    - Running in pytest or other non-GUI environment
    """
    # ast-grep-ignore: no-ida-try-import
    try:
        import idaapi
    except ImportError:
        return False

    is_idaq = getattr(idaapi, "is_idaq", None)
    return bool(is_idaq and is_idaq())


# Skip Qt imports entirely if not in GUI mode
_QT_AVAILABLE = _is_ida_gui_available()
QT_GRAPHICS_AVAILABLE = False

# --- Signal/Slot spelling compatibility --------------------------------------
#
# PyQt5 spells these ``pyqtSignal``/``pyqtSlot``; PySide6 spells them
# ``Signal``/``Slot``. Neither binding carries the other's names, so code
# written against one spelling raises a bare AttributeError under the other --
# exactly what this shim exists to hide. Resolve both spellings once and export
# them from the shim.
#
# The resolver must never import anything: importing a Qt binding inside a
# headless IDA can take the interpreter down with it. It only reads attributes
# off a module it was handed, and never writes to that module -- mutating a
# binding is process-global and would be seen by every other plugin loaded
# alongside us (and would corrupt ``hasattr(QtCore, "pyqtSignal")`` as a
# binding-detection idiom).

_SIGNAL_SLOT_SPELLINGS = (("Signal", "pyqtSignal"), ("Slot", "pyqtSlot"))


class _StubSignal:
    """No-op signal, so class-level signal definitions work headlessly."""

    def emit(self, *args, **kwargs) -> None:
        pass

    def connect(self, *args, **kwargs) -> None:
        pass

    def disconnect(self, *args, **kwargs) -> None:
        pass


def _stub_signal(*args, **kwargs) -> _StubSignal:
    """Stub signal factory for non-GUI environments."""
    return _StubSignal()


def _stub_slot(*args, **kwargs):
    """Stub slot decorator for non-GUI environments."""

    def decorate(func):
        return func

    return decorate


def _loaded_qtcore() -> Any | None:
    """Return an already-imported QtCore, or None.

    Reads ``sys.modules`` only. It must never import a binding, and never
    probe with ``importlib.util.find_spec`` either: importing Qt inside a
    headless IDA can take the interpreter down. A binding that is *already*
    loaded is safe to read -- headless IDA 9.1 ships with PyQt5 imported, and
    QtCore works fine there even though QtWidgets does not.
    """
    for module_name in ("PySide6.QtCore", "PyQt5.QtCore"):
        qtcore = sys.modules.get(module_name)
        if qtcore is not None:
            return qtcore
    return None


def _resolve_signal_slot(qtcore: Any | None) -> dict[str, Any]:
    """Resolve all four Signal/Slot spellings from whichever one ``qtcore`` has.

    Returns a mapping of every spelling to the single underlying factory, so a
    caller may use either binding's vocabulary. Missing names -- and a
    ``qtcore`` of None -- fall back to the headless stubs. Imports nothing
    and mutates nothing.

    >>> import types
    >>> names = _resolve_signal_slot(types.SimpleNamespace(Signal=int))
    >>> names["pyqtSignal"] is names["Signal"] is int
    True
    """
    resolved: dict[str, Any] = {}
    for pyside_name, pyqt_name in _SIGNAL_SLOT_SPELLINGS:
        factory = getattr(qtcore, pyside_name, None)
        if factory is None:
            factory = getattr(qtcore, pyqt_name, None)
        if factory is None:
            factory = _stub_signal if pyside_name == "Signal" else _stub_slot
        resolved[pyside_name] = factory
        resolved[pyqt_name] = factory
    return resolved


# Version detection constants (similar to six.PY2, six.PY3)
# Initialize with defaults, will be reassigned based on available Qt binding
QT5: bool = False
QT6: bool = False
QT_VERSION: Literal[5, 6] = 5  # type: ignore[assignment]
QT_BINDING: Literal["PyQt5", "PySide6"] = "PyQt5"  # type: ignore[assignment]
sip: Any = None

# Skip Qt imports if not in GUI mode - prevents errors in headless/idalib mode
if not _QT_AVAILABLE:
    # Create stub classes/values that will fail gracefully if used
    class ProxyClass: ...

    class ProxyNamespace: ...

    class QtCore(ProxyNamespace):
        class Qt(ProxyNamespace):
            # ItemDataRole enum values
            UserRole: int = ...  # type: ignore[assignment]

            # TextInteractionFlag enum values
            TextSelectableByMouse: int = ...  # type: ignore[assignment]

            # ContextMenuPolicy enum values
            CustomContextMenu: int = ...  # type: ignore[assignment]

            # Orientation enum values
            Vertical: int = ...  # type: ignore[assignment]

        class QSize(ProxyClass):
            def __init__(self, w: int, h: int) -> None: ...

        class QEventLoop(ProxyNamespace):
            # ProcessEventsFlag enum values
            ExcludeUserInputEvents: int = ...  # type: ignore[assignment]

        class QMetaObject(ProxyClass):
            @classmethod
            def connectSlotsByName(cls, *args) -> None: ...

        class QEvent(ProxyClass): ...

        class QObject(ProxyClass):
            flags: Any

            def metaObject(self): ...
            def objectName(self): ...

        class QTimer(ProxyClass): ...

        class QSortFilterProxyModel(ProxyClass):
            def __init__(self, parent: Any = ...) -> None: ...
            def setSourceModel(self, model: Any) -> None: ...
            def sourceModel(self) -> Any: ...
            def setFilterKeyColumn(self, column: int) -> None: ...
            def setFilterCaseSensitivity(self, cs: int) -> None: ...
            def setFilterRegularExpression(self, pattern: Any) -> None: ...
            def setFilterFixedString(self, pattern: str) -> None: ...
            def mapToSource(self, proxyIndex: Any) -> Any: ...
            def mapFromSource(self, sourceIndex: Any) -> Any: ...
            def sort(self, column: int, order: int = ...) -> None: ...

        # Signal/Slot compatibility: carry BOTH bindings' spellings, so code
        # written against either vocabulary keeps working headlessly.
        Signal = staticmethod(_stub_signal)
        pyqtSignal = staticmethod(_stub_signal)
        Slot = staticmethod(_stub_slot)
        pyqtSlot = staticmethod(_stub_slot)

    class QtGui(ProxyNamespace):
        class QColor(ProxyClass):
            def __init__(self, *args) -> None: ...
            def name(self) -> str: ...

        class QTextCursor(ProxyNamespace):
            # MoveOperation enum values
            End: int = ...  # type: ignore[assignment]

        class QBrush(ProxyClass):
            def __init__(self, color: Any) -> None: ...

        class QIcon(ProxyClass):
            class fromTheme(ProxyClass): ...

        class QConicalGradient(ProxyClass): ...

        class QLinearGradient(ProxyClass): ...

        class QRadialGradient(ProxyClass): ...

        class QPainter(ProxyClass): ...

        class QPalette(ProxyClass): ...

        class QFont(ProxyClass): ...

        class QFontDatabase(ProxyClass): ...

        class QCursor(ProxyClass): ...

        class QKeyEvent(ProxyClass): ...

        class QKeySequence(ProxyClass): ...

        class QPixmap(ProxyClass): ...

        class QShortcut(ProxyClass): ...

        class QAction(QtCore.QObject): ...

        class QActionGroup(QtCore.QObject): ...

        class QStandardItemModel(QtCore.QObject):
            def appendRow(self, item: Any) -> None: ...
            def item(self, row: int, column: int = ...) -> Any: ...
            def itemChanged(self): ...  # Signal

        class QStandardItem:
            def __init__(self, text: str = ...) -> None: ...
            def setCheckable(self, checkable: bool) -> None: ...
            def setCheckState(self, state: int) -> None: ...
            def checkState(self) -> int: ...
            def text(self) -> str: ...

    class QtWidgets(ProxyNamespace):
        class QApplication(QtCore.QObject):
            @staticmethod
            def translate(uiname, text, disambig): ...
            @staticmethod
            def processEvents(flags: int = ...) -> None: ...
            @staticmethod
            def setAttribute(attribute: int, on: bool = ...) -> None: ...

        class QSpacerItem(ProxyClass): ...

        class QSizePolicy(ProxyClass):
            Expanding: int = ...  # type: ignore[assignment]
            Fixed: int = ...  # type: ignore[assignment]

        class QButtonGroup(QtCore.QObject): ...

        class QLayout(QtCore.QObject):
            def addWidget(
                self,
                widget: Any,
                stretch: int = ...,
                alignment: Any = ...,
            ) -> None: ...
            def setContentsMargins(
                self, left: int, top: int, right: int, bottom: int
            ) -> None: ...
            def setSpacing(self, spacing: int) -> None: ...

        class QGridLayout(QLayout): ...

        class QBoxLayout(QLayout): ...

        class QHBoxLayout(QBoxLayout):
            def __init__(self, parent: Any = ...) -> None: ...
            def addSpacing(self, size: int) -> None: ...

        class QVBoxLayout(QBoxLayout):
            def __init__(self, parent: Any = ...) -> None: ...

        class QFormLayout(QLayout): ...

        class QWidget(QtCore.QObject):
            def __init__(self, parent: Any = ...) -> None: ...
            def font(self): ...
            def minimumSizeHint(self): ...
            def sizePolicy(self): ...
            def style(self): ...
            def width(self) -> int: ...
            def height(self) -> int: ...
            def resize(self, w: int, h: int) -> None: ...
            def setWindowTitle(self, title: str) -> None: ...

        class QDialog(QWidget): ...

        class QDialogButtonBox(QWidget):
            # StandardButton enum values
            Ok: int = ...  # type: ignore[assignment]
            Cancel: int = ...  # type: ignore[assignment]

            def __init__(self, buttons: int = ..., parent: Any = ...) -> None: ...
            def accepted(self): ...  # Signal
            def rejected(self): ...  # Signal

        class QColorDialog(QDialog): ...

        class QAbstractItemView(QWidget): ...

        class QComboBox(QWidget): ...

        class QMainWindow(QWidget): ...

        class QMessageBox(QWidget): ...

        class QStatusBar(QWidget): ...

        class QStyleFactory(ProxyClass): ...

        class QScrollArea(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setWidgetResizable(self, resizable: bool) -> None: ...
            def setWidget(self, widget: Any) -> None: ...
            def setFrameShape(self, shape: int) -> None: ...
            def widget(self) -> Any: ...

        class QSpinBox(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setRange(self, minimum: int, maximum: int) -> None: ...
            def setValue(self, val: int) -> None: ...
            def value(self) -> int: ...
            def valueChanged(self): ...  # Signal

        class QDoubleSpinBox(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setRange(self, minimum: float, maximum: float) -> None: ...
            def setDecimals(self, prec: int) -> None: ...
            def setValue(self, val: float) -> None: ...
            def value(self) -> float: ...
            def valueChanged(self): ...  # Signal

        class QTabWidget(QWidget): ...

        class QTextEdit(QWidget): ...

        class QPushButton(QWidget):
            def __init__(self, text: str = ..., parent: Any = ...) -> None: ...
            def setIcon(self, icon: Any) -> None: ...
            def setFlat(self, flat: bool) -> None: ...
            def setIconSize(self, size: Any) -> None: ...
            def setFixedSize(self, size: Any) -> None: ...
            def setToolTip(self, tip: str) -> None: ...
            def clicked(self): ...  # Signal

        class QToolButton(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setText(self, text: str) -> None: ...
            def setIcon(self, icon: Any) -> None: ...
            def setToolTip(self, tip: str) -> None: ...
            def setFixedSize(self, w: int, h: int) -> None: ...
            def setContentsMargins(
                self, left: int, top: int, right: int, bottom: int
            ) -> None: ...
            def setIconSize(self, size: Any) -> None: ...
            def setPopupMode(self, mode: int) -> None: ...
            def setMenu(self, menu: Any) -> None: ...
            def clicked(self): ...  # Signal

        class QMenu(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def addAction(self, *args: Any, **kwargs: Any) -> Any: ...
            def addSeparator(self) -> Any: ...
            def exec_(self, pos: Any) -> Any: ...

        class QLineEdit(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def text(self) -> str: ...
            def setText(self, text: str) -> None: ...
            def textMargins(self) -> Any: ...
            def setTextMargins(
                self, left: int, top: int, right: int, bottom: int
            ) -> None: ...
            def textChanged(self): ...  # Signal
            def editingFinished(self): ...  # Signal
            def clear(self) -> None: ...
            def resizeEvent(self, event: Any) -> None: ...

        class QTextBrowser(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def font(self): ...
            def setFont(self, font: Any) -> None: ...
            def setReadOnly(self, readonly: bool) -> None: ...
            def setOpenLinks(self, open: bool) -> None: ...
            def setFrameShape(self, shape: int) -> None: ...
            def setMaximumHeight(self, h: int) -> None: ...
            def setVerticalScrollBarPolicy(self, policy: int) -> None: ...
            def setHorizontalScrollBarPolicy(self, policy: int) -> None: ...
            def setHtml(self, html: str) -> None: ...
            def moveCursor(self, operation: int, mode: int = ...) -> None: ...
            def setTextColor(self, color: Any) -> None: ...
            def insertPlainText(self, text: str) -> None: ...
            def clear(self) -> None: ...

        class QLabel(QWidget):
            def __init__(self, text: str = ..., parent: Any = ...) -> None: ...
            def setText(self, text: str) -> None: ...
            def setTextInteractionFlags(self, flags: int) -> None: ...
            def repaint(self) -> None: ...

        class QTableWidget(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setColumnCount(self, columns: int) -> None: ...
            def setRowCount(self, rows: int) -> None: ...
            def rowCount(self) -> int: ...
            def setHorizontalHeaderLabels(self, labels: list[str]) -> None: ...
            def horizontalHeader(self) -> Any: ...
            def setItem(self, row: int, column: int, item: Any) -> None: ...
            def item(self, row: int, column: int) -> Any: ...
            def setSortingEnabled(self, enable: bool) -> None: ...
            def setSelectionBehavior(self, behavior: int) -> None: ...
            def setEditTriggers(self, triggers: int) -> None: ...
            def setRowHidden(self, row: int, hide: bool) -> None: ...
            def isRowHidden(self, row: int) -> bool: ...
            def setContextMenuPolicy(self, policy: int) -> None: ...
            def customContextMenuRequested(self): ...  # Signal
            def viewport(self) -> Any: ...
            def indexAt(self, pos: Any) -> Any: ...
            def selectionModel(self) -> Any: ...

        class QTableWidgetItem:
            def __init__(self, text: str = ...) -> None: ...
            def setText(self, text: str) -> None: ...
            def text(self) -> str: ...
            def setFlags(self, flags: int) -> None: ...
            def setTextAlignment(self, alignment: int) -> None: ...
            def font(self) -> Any: ...
            def setFont(self, font: Any) -> None: ...

        class QTreeView(QAbstractItemView):
            def __init__(self, parent: Any = ...) -> None: ...
            def setModel(self, model: Any) -> None: ...
            def model(self) -> Any: ...
            def header(self) -> Any: ...
            def setRootIsDecorated(self, show: bool) -> None: ...
            def setAlternatingRowColors(self, enable: bool) -> None: ...
            def setExpandsOnDoubleClick(self, enable: bool) -> None: ...
            def setSelectionMode(self, mode: int) -> None: ...
            def setSelectionBehavior(self, behavior: int) -> None: ...
            def setEditTriggers(self, triggers: int) -> None: ...
            def setSortingEnabled(self, enable: bool) -> None: ...
            def setContextMenuPolicy(self, policy: int) -> None: ...
            def customContextMenuRequested(self): ...  # Signal
            def selectionModel(self) -> Any: ...
            def viewport(self) -> Any: ...
            def indexAt(self, pos: Any) -> Any: ...
            def expandAll(self) -> None: ...
            def resizeColumnToContents(self, column: int) -> None: ...

        class QTreeWidget(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setColumnCount(self, columns: int) -> None: ...
            def setHeaderLabels(self, labels: list[str]) -> None: ...
            def header(self) -> Any: ...
            def setAlternatingRowColors(self, enable: bool) -> None: ...
            def setExpandsOnDoubleClick(self, enable: bool) -> None: ...
            def setSelectionMode(self, mode: int) -> None: ...
            def itemDoubleClicked(self): ...  # Signal
            def setContextMenuPolicy(self, policy: int) -> None: ...
            def customContextMenuRequested(self): ...  # Signal
            def clear(self) -> None: ...
            def addTopLevelItem(self, item: Any) -> None: ...
            def expandAll(self) -> None: ...
            def selectedItems(self) -> list[Any]: ...
            def itemAt(self, pos: Any) -> Any: ...
            def viewport(self) -> Any: ...

            ExtendedSelection: int = ...  # type: ignore[assignment]

        class QTreeWidgetItem:
            def __init__(self, parent: Any = ..., strings: list[str] = ...) -> None: ...
            def setData(self, column: int, role: int, value: Any) -> None: ...
            def data(self, column: int, role: int) -> Any: ...
            def setForeground(self, column: int, brush: Any) -> None: ...
            def setText(self, column: int, text: str) -> None: ...
            def text(self, column: int) -> str: ...
            def parent(self) -> Any: ...
            def childCount(self) -> int: ...
            def child(self, index: int) -> Any: ...

        class QFileDialog:
            @staticmethod
            def getExistingDirectory(
                parent: Any = ..., caption: str = ..., directory: str = ...
            ) -> str: ...
            @staticmethod
            def getSaveFileName(
                parent: Any = ...,
                caption: str = ...,
                directory: str = ...,
                filter: str = ...,
            ) -> tuple[str, str]: ...

        class QCheckBox(QWidget):
            def __init__(self, text: str = ..., parent: Any = ...) -> None: ...
            def toggled(self): ...  # Signal

        class QSplitter(QWidget):
            def __init__(self, orientation: int = ..., parent: Any = ...) -> None: ...
            def addWidget(self, widget: Any) -> None: ...
            def setSizes(self, sizes: list[int]) -> None: ...

        class QGroupBox(QWidget):
            def __init__(self, title: str = ..., parent: Any = ...) -> None: ...

        class QFrame(QWidget):
            def __init__(self, parent: Any = ...) -> None: ...
            def setFrameShape(self, shape: int) -> None: ...
            def setFrameShadow(self, shadow: int) -> None: ...

            HLine: int = ...  # type: ignore[assignment]
            VLine: int = ...  # type: ignore[assignment]
            Sunken: int = ...  # type: ignore[assignment]

        class QHeaderView:
            Stretch: int = ...  # type: ignore[assignment]
            ResizeToContents: int = ...  # type: ignore[assignment]

            def setSectionResizeMode(self, logicalIndex: int, mode: int) -> None: ...
            def resizeSections(self, mode: int) -> None: ...

        class QStyle:
            SP_LineEditClearButton: int = ...  # type: ignore[assignment]
            SP_DirOpenIcon: int = ...  # type: ignore[assignment]

            def standardIcon(self, standardIcon: int) -> Any: ...

    # Type aliases for convenience imports - reference the classes from namespaces
    Qt = QtCore.Qt
    QEvent = QtCore.QEvent
    QEventLoop = QtCore.QEventLoop
    QObject = QtCore.QObject
    QSize = QtCore.QSize
    QTimer = QtCore.QTimer
    QBrush = QtGui.QBrush
    QColor = QtGui.QColor
    QCursor = QtGui.QCursor
    QFont = QtGui.QFont
    QIcon = QtGui.QIcon
    QKeyEvent = QtGui.QKeyEvent
    QKeySequence = QtGui.QKeySequence
    QPalette = QtGui.QPalette
    QPixmap = QtGui.QPixmap
    QShortcut = QtGui.QShortcut
    QStandardItem = QtGui.QStandardItem
    QStandardItemModel = QtGui.QStandardItemModel
    QTextCursor = QtGui.QTextCursor
    QAbstractItemView = QtWidgets.QAbstractItemView
    QApplication = QtWidgets.QApplication
    QCheckBox = QtWidgets.QCheckBox
    QComboBox = QtWidgets.QComboBox
    QDialog = QtWidgets.QDialog
    QDialogButtonBox = QtWidgets.QDialogButtonBox
    QFileDialog = QtWidgets.QFileDialog
    QFrame = QtWidgets.QFrame
    QHBoxLayout = QtWidgets.QHBoxLayout
    QHeaderView = QtWidgets.QHeaderView
    QLabel = QtWidgets.QLabel
    QLineEdit = QtWidgets.QLineEdit
    QMainWindow = QtWidgets.QMainWindow
    QMenu = QtWidgets.QMenu
    QMessageBox = QtWidgets.QMessageBox
    QPushButton = QtWidgets.QPushButton
    QScrollArea = QtWidgets.QScrollArea
    QSizePolicy = QtWidgets.QSizePolicy
    QSpinBox = QtWidgets.QSpinBox
    QDoubleSpinBox = QtWidgets.QDoubleSpinBox
    QSplitter = QtWidgets.QSplitter
    QGroupBox = QtWidgets.QGroupBox
    QStatusBar = QtWidgets.QStatusBar
    QStyle = QtWidgets.QStyle
    QStyleFactory = QtWidgets.QStyleFactory
    QTabWidget = QtWidgets.QTabWidget
    QTableWidget = QtWidgets.QTableWidget
    QTableWidgetItem = QtWidgets.QTableWidgetItem
    QTextBrowser = QtWidgets.QTextBrowser
    QTextEdit = QtWidgets.QTextEdit
    QToolButton = QtWidgets.QToolButton
    QTreeView = QtWidgets.QTreeView
    QTreeWidget = QtWidgets.QTreeWidget
    QTreeWidgetItem = QtWidgets.QTreeWidgetItem
    QVBoxLayout = QtWidgets.QVBoxLayout
    QWidget = QtWidgets.QWidget
    QSortFilterProxyModel = QtCore.QSortFilterProxyModel
    _QT_MODULE = None

    # Pre-combined TextInteractionFlag constant for headless mode
    TEXT_SELECTABLE = 0

else:
    import idaapi

    # AlpeIV/d810-ng_IDA9.1: a separate PySide6 install must not override
    # the Qt 5 host. Keep the import fallback for unknown host versions.
    _host_version = getattr(idaapi, "get_kernel_version", lambda: "")()
    try:
        if str(_host_version).split(".")[:2] in (["9", "0"], ["9", "1"]):
            raise ImportError(f"skipped for IDA {_host_version} (Qt 5)")
        from PySide6 import QtCore, QtGui, QtWidgets
        from PySide6.QtCore import QEvent, QObject, Qt, QTimer
        from PySide6.QtGui import (
            QBrush,
            QColor,
            QCursor,
            QFont,
            QIcon,
            QKeyEvent,
            QKeySequence,
            QPalette,
            QPixmap,
            QShortcut,
            QStandardItem,
            QStandardItemModel,
            QTextCursor,
        )
        from PySide6.QtWidgets import (
            QAbstractItemView,
            QApplication,
            QCheckBox,
            QComboBox,
            QDialog,
            QDialogButtonBox,
            QDoubleSpinBox,
            QFileDialog,
            QFrame,
            QGroupBox,
            QHBoxLayout,
            QHeaderView,
            QLabel,
            QLineEdit,
            QMainWindow,
            QMenu,
            QMessageBox,
            QPushButton,
            QScrollArea,
            QSizePolicy,
            QSpinBox,
            QSplitter,
            QStatusBar,
            QStyleFactory,
            QTableWidget,
            QTableWidgetItem,
            QTabWidget,
            QTextBrowser,
            QTextEdit,
            QToolButton,
            QTreeWidget,
            QTreeWidgetItem,
            QVBoxLayout,
            QWidget,
        )

        QT_VERSION = 6  # type: ignore[assignment]
        QT_BINDING = "PySide6"  # type: ignore[assignment]
        QT5 = False
        QT6 = True
        _QT_MODULE = "PySide6"
        QT_GRAPHICS_AVAILABLE = all(
            hasattr(QtWidgets, name) for name in ("QGraphicsScene", "QGraphicsView")
        )

        # Pre-combined TextInteractionFlag for text selection (PySide6)
        TEXT_SELECTABLE = QtCore.Qt.TextInteractionFlag(
            QtCore.Qt.TextSelectableByMouse.value
            | QtCore.Qt.TextSelectableByKeyboard.value
        )
    except ImportError as pyside_error:
        # Older IDA builds use PyQt5 and may omit the bundled sip module.
        try:
            from PyQt5 import QtCore, QtGui, QtWidgets
            from PyQt5.QtCore import QEvent, QObject, Qt, QTimer
            from PyQt5.QtGui import (
                QBrush,
                QColor,
                QCursor,
                QFont,
                QIcon,
                QKeyEvent,
                QKeySequence,
                QPalette,
                QPixmap,
                QStandardItem,
                QStandardItemModel,
                QTextCursor,
            )
            from PyQt5.QtWidgets import (
                QAbstractItemView,
                QApplication,
                QCheckBox,
                QComboBox,
                QDialog,
                QDialogButtonBox,
                QDoubleSpinBox,
                QFileDialog,
                QFrame,
                QGroupBox,
                QHBoxLayout,
                QHeaderView,
                QLabel,
                QLineEdit,
                QMainWindow,
                QMenu,
                QMessageBox,
                QPushButton,
                QScrollArea,
                QShortcut,
                QSizePolicy,
                QSpinBox,
                QSplitter,
                QStatusBar,
                QStyleFactory,
                QTableWidget,
                QTableWidgetItem,
                QTabWidget,
                QTextBrowser,
                QTextEdit,
                QToolButton,
                QTreeWidget,
                QTreeWidgetItem,
                QVBoxLayout,
                QWidget,
            )

            try:
                from PyQt5 import sip
            except ImportError:
                try:
                    import sip
                except ImportError:
                    sip = None

            QT_VERSION = 5  # type: ignore[assignment]
            QT_BINDING = "PyQt5"  # type: ignore[assignment]
            QT5 = True
            QT6 = False
            _QT_MODULE = "PyQt5"
            QT_GRAPHICS_AVAILABLE = all(
                hasattr(QtWidgets, name)
                for name in ("QGraphicsScene", "QGraphicsView")
            )

            # Pre-combined TextInteractionFlag for text selection (PyQt5)
            TEXT_SELECTABLE = (
                QtCore.Qt.TextSelectableByMouse | QtCore.Qt.TextSelectableByKeyboard
            )
        except ImportError as pyqt_error:
            raise ImportError(
                f"Unable to load IDA Qt bindings. PySide6: {pyside_error}. "
                f"PyQt5: {pyqt_error}"
            ) from pyqt_error
    else:
        # shiboken6 is only needed for PySide6
        try:
            import shiboken6  # import shiboken6 for PySide6 only
        except ImportError:
            print(
                "shiboken6 could not be imported. Please ensure it is installed.",
                file=sys.stderr,
                flush=True,
            )
            shiboken6 = None


def _setup_compatibility() -> None:
    """
    Set up compatibility shims for API differences between PyQt5 and PySide6.

    This function handles:
    - exec_() vs exec() method naming differences
    - Keyboard modifier enum access patterns
    - pyqtSignal/pyqtSlot aliases for PySide6
    """
    if not _QT_AVAILABLE:
        return
    if not QT_VERSION or QT_VERSION != 6:
        return

    # PySide6 uses exec() instead of exec_()
    # Create exec_ alias for backward compatibility
    if not hasattr(QMessageBox, "exec_"):
        QMessageBox.exec_ = QMessageBox.exec  # type: ignore[method-assign]
    if not hasattr(QMenu, "exec_"):
        QMenu.exec_ = QMenu.exec  # type: ignore[method-assign]
    if not hasattr(QDialog, "exec_"):
        QDialog.exec_ = QDialog.exec  # type: ignore[method-assign]

    # Ensure keyboard modifier shortcuts work (Qt.CTRL, Qt.ALT, etc.)
    # PySide6 may use different enum access patterns
    if not hasattr(Qt, "CTRL"):
        if hasattr(Qt, "KeyboardModifier"):
            Qt.CTRL = Qt.KeyboardModifier.ControlModifier  # type: ignore[attr-defined]
        elif hasattr(Qt, "ControlModifier"):
            Qt.CTRL = Qt.ControlModifier  # type: ignore[attr-defined]
    if not hasattr(Qt, "ALT"):
        if hasattr(Qt, "KeyboardModifier"):
            Qt.ALT = Qt.KeyboardModifier.AltModifier  # type: ignore[attr-defined]
        elif hasattr(Qt, "AltModifier"):
            Qt.ALT = Qt.AltModifier  # type: ignore[attr-defined]
    if not hasattr(Qt, "SHIFT"):
        if hasattr(Qt, "KeyboardModifier"):
            Qt.SHIFT = Qt.KeyboardModifier.ShiftModifier  # type: ignore[attr-defined]
        elif hasattr(Qt, "ShiftModifier"):
            Qt.SHIFT = Qt.ShiftModifier  # type: ignore[attr-defined]

    # QTreeWidget selection mode compatibility
    # PySide6 uses QAbstractItemView.SelectionMode.ExtendedSelection
    # PyQt5 uses QTreeWidget.ExtendedSelection
    # Add compatibility attributes to QTreeWidget for PySide6
    # In PySide6, SelectionMode enum exists but hasattr returns False
    # Try direct access - it may work even though hasattr returns False
    try:
        # Direct access to enum values (works even if hasattr returns False)
        QTreeWidget.ExtendedSelection = (
            QAbstractItemView.SelectionMode.ExtendedSelection
        )  # type: ignore[attr-defined]
        QTreeWidget.SingleSelection = QAbstractItemView.SelectionMode.SingleSelection  # type: ignore[attr-defined]
        QTreeWidget.MultiSelection = QAbstractItemView.SelectionMode.MultiSelection  # type: ignore[attr-defined]
        QTreeWidget.NoSelection = QAbstractItemView.SelectionMode.NoSelection  # type: ignore[attr-defined]
        QTreeWidget.ContiguousSelection = (
            QAbstractItemView.SelectionMode.ContiguousSelection
        )  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        # Fallback: try QTreeWidget.SelectionMode (shouldn't happen in PySide6)
        try:
            QTreeWidget.ExtendedSelection = QTreeWidget.SelectionMode.ExtendedSelection  # type: ignore[attr-defined]
            QTreeWidget.SingleSelection = QTreeWidget.SelectionMode.SingleSelection  # type: ignore[attr-defined]
            QTreeWidget.MultiSelection = QTreeWidget.SelectionMode.MultiSelection  # type: ignore[attr-defined]
            QTreeWidget.NoSelection = QTreeWidget.SelectionMode.NoSelection  # type: ignore[attr-defined]
            QTreeWidget.ContiguousSelection = (
                QTreeWidget.SelectionMode.ContiguousSelection
            )  # type: ignore[attr-defined]
        except (AttributeError, TypeError):
            # If both fail, we can't set up the compatibility shim
            # This should not happen in normal circumstances
            pass


def set_high_dpi_attributes() -> None:
    """
    Set High DPI scaling attributes appropriate for the Qt version.

    In Qt5, we need to explicitly enable High DPI scaling.
    In Qt6, High DPI scaling is enabled by default, but we can set rounding policy.

    This function should be called before creating the QApplication instance
    for best results.
    """
    if not _QT_AVAILABLE or QApplication is None:
        return
    if QT_VERSION == 5:
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)  # type: ignore[attr-defined]
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)  # type: ignore[attr-defined]
    elif QT_VERSION == 6:
        # Qt6: High DPI scaling is always enabled, but we can set rounding policy
        try:
            QApplication.setAttribute(
                Qt.HighDpiScaleFactorRoundingPolicy.PassThrough,
                True,  # type: ignore[attr-defined]
            )
        except AttributeError:
            # Attribute might not exist in all Qt6 versions
            pass


def get_text_margins_as_tuple(line_edit: "QLineEdit") -> tuple[int, int, int, int]:
    """
    Get text margins from a QLineEdit as a tuple, compatible with both Qt5 and Qt6.

    In both Qt5 and Qt6, textMargins() returns a QMargins object.
    This function converts it to a tuple for easier use.

    Args:
        line_edit: The QLineEdit widget to get margins from.

    Returns:
        A tuple (left, top, right, bottom) of margin values.
    """
    # QLineEdit uses textMargins() method, not getTextMargins()
    margins = line_edit.textMargins()
    # QMargins object has left(), top(), right(), bottom() methods
    if hasattr(margins, "left"):
        # QMargins object (both Qt5 and Qt6)
        return (margins.left(), margins.top(), margins.right(), margins.bottom())
    else:
        # Fallback: if it's already a tuple, return as-is
        return margins


def qt_flag_or(*flags: Any) -> Any:
    """
    Helper function to combine Qt flags that works with both PyQt5 and PySide6.

    In PySide6, enum flags need to use .value for bitwise operations, and the result
    must be converted back to the original flag family. In PyQt5, values are
    generally integers but may still be a QFlags wrapper.

    Args:
        *flags: Variable number of Qt flag enum values to combine.

    Returns:
        Combined flags in the same family as the first argument, or an integer
        when the binding does not expose a constructible flag wrapper.
    """
    if not flags:
        return 0

    result = 0
    for flag in flags:
        # PySide6: use .value, PyQt5: flags are already integers
        flag_value = flag.value if hasattr(flag, "value") else int(flag)
        result |= flag_value

    # Preserve the first flag's family.  Qt uses distinct wrappers for item,
    # alignment, dialog, and text-interaction flags; coercing every result to
    # ItemFlag works only for item.setFlags() and breaks other Qt setters.
    try:
        return type(flags[0])(result)
    except (ValueError, TypeError):
        return result


def wrapinstance(ptr: int, base) -> object:
    """
    Wrap a C++ pointer as a Python Qt object, compatible with both PyQt5 and PySide6.

    In PyQt5, this is sip.wrapinstance().
    In PySide6, this is shiboken6.wrapInstance() (note the capital I).

    Args:
        ptr: Integer pointer value to wrap.
        base: Base class type (e.g., QWidget, QMenu).

    Returns:
        Wrapped Qt object instance.
    """
    if QT6:
        return shiboken6.wrapInstance(ptr, base)  # type: ignore[name-defined]
    if sip is None:
        raise RuntimeError("PyQt5 requires sip to wrap a C++ pointer.")
    return sip.wrapinstance(ptr, base)


# Set up compatibility shims immediately upon import
_setup_compatibility()

# Both bindings' Signal/Slot spellings, resolved once. Import these from the
# shim rather than reaching for ``QtCore.pyqtSignal`` / ``QtCore.Signal``:
# only one of those exists on any given binding, and the shim does not write
# the missing one back onto the shared binding module.
# Signals do not need real GUI mode -- only the widget imports do. When the
# shim is stubbed out but a binding happens to be loaded already (headless IDA
# 9.1), resolve against the real thing instead of handing back a no-op.
_SIGNAL_SLOT_SOURCE = QtCore if _QT_AVAILABLE else _loaded_qtcore()
_SIGNAL_SLOT = _resolve_signal_slot(_SIGNAL_SLOT_SOURCE)
Signal = _SIGNAL_SLOT["Signal"]
pyqtSignal = _SIGNAL_SLOT["pyqtSignal"]
Slot = _SIGNAL_SLOT["Slot"]
pyqtSlot = _SIGNAL_SLOT["pyqtSlot"]

if not _QT_AVAILABLE:
    # Keep the stub namespace agreeing with the module-level names, so
    # ``QtCore.Signal`` and ``qt_shim.Signal`` never disagree.
    for _name, _factory in _SIGNAL_SLOT.items():
        setattr(QtCore, _name, staticmethod(_factory))
    del _name, _factory

# Export all Qt classes and constants for easy importing
__all__ = [
    # Version constants (similar to six.PY2, six.PY3)
    "QT5",
    "QT6",
    "QT_VERSION",
    "QT_BINDING",
    "QT_GRAPHICS_AVAILABLE",
    # Qt modules (for module-style imports)
    "QtCore",
    "QtGui",
    "QtWidgets",
    # Signal/Slot (both bindings' spellings; see _resolve_signal_slot)
    "Signal",
    "Slot",
    "pyqtSignal",
    "pyqtSlot",
    # Qt Core
    "Qt",
    "QEvent",
    "QEventLoop",
    "QObject",
    "QSize",
    "QTimer",
    # Qt Gui
    "QBrush",
    "QCursor",
    "QFont",
    "QKeyEvent",
    "QKeySequence",
    "QPalette",
    "QPixmap",
    "QColor",
    "QIcon",
    "QStandardItem",
    "QStandardItemModel",
    "QTextCursor",
    # Qt Widgets
    "QAbstractItemView",
    "QApplication",
    "QCheckBox",
    "QComboBox",
    "QDialog",
    "QDialogButtonBox",
    "QFileDialog",
    "QFrame",
    "QGroupBox",
    "QHBoxLayout",
    "QHeaderView",
    "QLabel",
    "QLineEdit",
    "QMainWindow",
    "QMenu",
    "QMessageBox",
    "QPushButton",
    "QScrollArea",
    "QShortcut",
    "QSizePolicy",
    "QSpinBox",
    "QDoubleSpinBox",
    "QSplitter",
    "QStatusBar",
    "QStyle",
    "QStyleFactory",
    "QTabWidget",
    "QTableWidget",
    "QTableWidgetItem",
    "QTextBrowser",
    "QTextEdit",
    "QToolButton",
    "QTreeView",
    "QTreeWidget",
    "QTreeWidgetItem",
    "QVBoxLayout",
    "QWidget",
    "QSizePolicy",
    "QSortFilterProxyModel",
    # Utility functions
    "set_high_dpi_attributes",
    "get_text_margins_as_tuple",
    "qt_flag_or",
    "wrapinstance",
    # Constants
    "TEXT_SELECTABLE",
]
