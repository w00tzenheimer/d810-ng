"""Thin dockable Qt adapter for registered-pass recipe composition."""

from __future__ import annotations

import json

from d810.core import typing
from d810.core.logging import getLogger
from d810.ui.workbench_recipe_logic import (
    STATE_MACHINE_NATIVE_PASS_IDS,
    enables_dangerous_executable_readonly,
    parse_state_cff_minimum_constant,
    project_catalog_rows,
    project_draft_rows,
    project_recipe_strategy,
    recipe_action_states,
    recipe_option_summary,
    should_accept_recipe_result,
    state_cff_minimum_constant_from_config_json,
)

logger = getLogger("d810.ui")

try:
    import ida_kernwin

    IDA_AVAILABLE = True
except ImportError:
    ida_kernwin = None  # type: ignore[assignment]
    IDA_AVAILABLE = False


if IDA_AVAILABLE:
    from d810.qt_shim import QtCore, QtGui, QtWidgets

    WOPN_NOT_CLOSED_BY_ESC = getattr(ida_kernwin, "WOPN_NOT_CLOSED_BY_ESC", 0x100)

    def _user_role() -> int:
        try:
            return int(QtCore.Qt.ItemDataRole.UserRole)
        except AttributeError:
            return int(QtCore.Qt.UserRole)

    class _ActionStrip(QtWidgets.QWidget):
        """Wrap the action groups only when their native labels need it."""

        def __init__(self, groups):
            super().__init__()
            self.box = QtWidgets.QVBoxLayout(self)
            self.box.setContentsMargins(0, 0, 0, 0)
            self.box.setSpacing(4)
            self.groups = []
            for buttons in groups:
                row = QtWidgets.QHBoxLayout()
                row.setSpacing(4)
                row.addStretch()
                for button in buttons:
                    row.addWidget(button)
                self.groups.append(row)
                self.box.addLayout(row)

        def resizeEvent(self, event):
            direction = QtWidgets.QBoxLayout.Direction
            needed = (
                sum(row.minimumSize().width() for row in self.groups)
                + self.box.spacing()
            )
            self.box.setDirection(
                direction.LeftToRight
                if event.size().width() >= needed
                else direction.TopToBottom
            )
            super().resizeEvent(event)

        def minimumSizeHint(self):
            return QtCore.QSize(
                max(row.minimumSize().width() for row in self.groups),
                self.box.minimumSize().height(),
            )

    class _RecipeSplitter(QtWidgets.QSplitter):
        def resizeEvent(self, event):
            orientation = QtCore.Qt.Orientation
            target = (
                orientation.Vertical
                if event.size().width() < 760
                else orientation.Horizontal
            )
            if self.orientation() != target:
                self.setOrientation(target)
            super().resizeEvent(event)

    class WorkbenchRecipePanel(ida_kernwin.PluginForm):
        """Companion dock whose policy and mutations remain service-owned."""

        TITLE = "d810-ng Recipe Composer"
        _SORT_KEYS = ("name", "pass_id", "maturity", "backend", "stage")

        def __init__(
            self,
            adapter: typing.Any,
            *,
            refresh_workbench: typing.Callable[[], None] | None = None,
            open_project_profile: typing.Callable[[typing.Any], None] | None = None,
        ) -> None:
            ida_kernwin.PluginForm.__init__(self)
            self._adapter = adapter
            self._refresh_workbench = refresh_workbench
            self._open_project_profile = open_project_profile
            self._catalog_entries = tuple(adapter.catalog())
            case = getattr(adapter, "case", None)
            self._case = case() if callable(case) else None
            self._draft, self._validation = adapter.reset()
            self._catalog_by_id = {
                entry.pass_id: entry for entry in self._catalog_entries
            }
            self._catalog_rows: tuple[typing.Any, ...] = ()
            self._draft_rows: tuple[typing.Any, ...] = ()
            self._draft_by_item: dict[str, typing.Any] = {}
            self._closed = False
            self.parent: typing.Any = None

            self.context_label = QtWidgets.QLabel()
            self.validation_label = QtWidgets.QLabel()
            self.strategy_label = QtWidgets.QLabel()
            self.strategy_label.setWordWrap(True)
            self.search_edit = QtWidgets.QLineEdit()
            self.search_edit.setPlaceholderText(
                "Search registered passes and transforms"
            )
            self.sort_combo = QtWidgets.QComboBox()
            for label in ("Name", "Pass ID", "Maturity", "Backend", "Stage"):
                self.sort_combo.addItem(label)

            self.catalog_model = QtGui.QStandardItemModel()
            self.catalog_model.setHorizontalHeaderLabels(["Available passes"])
            self.catalog_tree = QtWidgets.QTreeView()
            self.catalog_tree.setModel(self.catalog_model)
            self.catalog_tree.setRootIsDecorated(True)
            self.catalog_tree.setEditTriggers(
                QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers
            )

            self.draft_model = QtGui.QStandardItemModel()
            self.draft_model.setHorizontalHeaderLabels(
                ["#", "State", "Preflight", "Pass"]
            )
            self.draft_tree = QtWidgets.QTreeView()
            self.draft_tree.setModel(self.draft_model)
            self.draft_tree.setRootIsDecorated(False)
            self.draft_tree.setSortingEnabled(False)
            self.draft_tree.setEditTriggers(
                QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers
            )

            self.detail = QtWidgets.QPlainTextEdit()
            self.detail.setReadOnly(True)

            self.edit_buttons: dict[str, typing.Any] = {}
            for action_id, label in (
                ("add", "Add to draft"),
                ("remove", "Remove"),
                ("toggle", "Enable / disable"),
                ("up", "Move up"),
                ("down", "Move down"),
                ("options", "Edit options"),
            ):
                self.edit_buttons[action_id] = QtWidgets.QPushButton(label)

            self.action_buttons: dict[str, typing.Any] = {}
            for action_id, label in (
                ("reset", "Reset to effective pipeline"),
                ("analyze", "Analyze recipe"),
                ("apply_once", "Apply once"),
                ("save_function", "Save for Deobfuscate This"),
                ("save_project", "Save as project profile"),
            ):
                self.action_buttons[action_id] = QtWidgets.QPushButton(label)

            self.search_edit.textChanged.connect(self._render)
            self.sort_combo.currentIndexChanged.connect(self._render)
            self.catalog_tree.selectionModel().currentChanged.connect(
                self._catalog_selection_changed
            )
            self.draft_tree.clicked.connect(self._draft_selection_changed)
            self.catalog_tree.clicked.connect(self._catalog_selection_changed)
            self.draft_tree.selectionModel().currentChanged.connect(
                self._draft_selection_changed
            )
            self.edit_buttons["add"].clicked.connect(self._add_pass)
            self.edit_buttons["remove"].clicked.connect(self._remove_pass)
            self.edit_buttons["toggle"].clicked.connect(self._toggle_pass)
            self.edit_buttons["up"].clicked.connect(
                lambda checked=False: self._move_pass(-1)
            )
            self.edit_buttons["down"].clicked.connect(
                lambda checked=False: self._move_pass(1)
            )
            self.edit_buttons["options"].clicked.connect(self._edit_options)
            self.action_buttons["reset"].clicked.connect(self._reset)
            self.action_buttons["analyze"].clicked.connect(self._analyze)
            self.action_buttons["apply_once"].clicked.connect(self._apply_once)
            self.action_buttons["save_function"].clicked.connect(self._save_function)
            self.action_buttons["save_project"].clicked.connect(self._save_project)

            self.raw_options = QtWidgets.QCheckBox("Show JSON")
            self.raw_options.toggled.connect(self._draft_selection_changed)
            self.draft_title = QtWidgets.QLabel()
            self._render()

        def OnCreate(self, form: typing.Any) -> None:
            self.parent = self.FormToPyQtWidget(form)
            layout = QtWidgets.QVBoxLayout(self.parent)
            layout.setContentsMargins(10, 8, 10, 8)
            layout.setSpacing(4)
            header = QtWidgets.QHBoxLayout()
            header.addWidget(self.context_label, 1)
            header.addWidget(self.validation_label)
            layout.addLayout(header)
            layout.addWidget(self.strategy_label)
            for tree in (self.catalog_tree, self.draft_tree):
                tree.setUniformRowHeights(True)
                tree.setAlternatingRowColors(True)
                tree.setStyleSheet("QTreeView::item { padding: 1px 4px; }")
            self.catalog_tree.setIndentation(14)

            self.panes = _RecipeSplitter()
            self.panes.setChildrenCollapsible(False)
            library = QtWidgets.QWidget()
            catalog = QtWidgets.QVBoxLayout(library)
            catalog.setContentsMargins(0, 0, 0, 0)
            catalog.setSpacing(4)
            title = QtWidgets.QHBoxLayout()
            title.addWidget(QtWidgets.QLabel("<b>Available passes</b>"), 1)
            title.addWidget(self.edit_buttons["add"])
            catalog.addLayout(title)
            filters = QtWidgets.QHBoxLayout()
            self.search_edit.setClearButtonEnabled(True)
            filters.addWidget(self.search_edit, 1)
            filters.addWidget(QtWidgets.QLabel("Sort by"))
            filters.addWidget(self.sort_combo)
            catalog.addLayout(filters)
            self.catalog_tree.setHeaderHidden(True)
            catalog.addWidget(self.catalog_tree, 1)

            self.panes.addWidget(library)

            draft = QtWidgets.QWidget()
            pipeline = QtWidgets.QVBoxLayout(draft)
            pipeline.setContentsMargins(0, 0, 0, 0)
            pipeline.setSpacing(4)
            pipeline.addWidget(self.draft_title)
            for column in range(3):
                self.draft_tree.header().setSectionResizeMode(
                    column, QtWidgets.QHeaderView.ResizeMode.ResizeToContents
                )
            pipeline.addWidget(self.draft_tree, 1)
            pipeline.addWidget(
                _ActionStrip(
                    [
                        [self.edit_buttons[k] for k in ("up", "down", "remove")],
                        [self.edit_buttons[k] for k in ("toggle", "options")],
                    ]
                )
            )
            self.panes.addWidget(draft)
            self.panes.setSizes([350, 520])
            layout.addWidget(self.panes, 1)

            inspector = QtWidgets.QHBoxLayout()
            inspector.setContentsMargins(8, 3, 8, 3)
            self.detail.setAccessibleName("Pass details")
            self.detail.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
            self.detail.viewport().setAutoFillBackground(False)
            self.detail.setFixedHeight(self.detail.fontMetrics().lineSpacing() * 3 + 10)
            inspector.addWidget(self.detail, 1)
            inspector.addWidget(self.raw_options)
            layout.addLayout(inspector)
            layout.addWidget(
                _ActionStrip(
                    [
                        [
                            self.action_buttons[k]
                            for k in ("reset", "analyze", "apply_once")
                        ],
                        [
                            self.action_buttons[k]
                            for k in ("save_function", "save_project")
                        ],
                    ]
                )
            )
            self._render()

        def OnClose(self, form: typing.Any) -> None:
            del form
            self._closed = True
            self.parent = None

        def close(self) -> None:
            if self._closed:
                return
            self._closed = True
            if self.GetWidget() is not None:
                self.Close(ida_kernwin.PluginForm.WCLS_SAVE)

        def show(self) -> bool:
            shown = ida_kernwin.PluginForm.Show(
                self,
                self.TITLE,
                options=ida_kernwin.PluginForm.WOPN_PERSIST,
            )
            if shown:
                ida_kernwin.display_widget(
                    self.GetWidget(),
                    WOPN_NOT_CLOSED_BY_ESC,
                    None,
                )
                ida_kernwin.set_dock_pos(
                    self.TITLE,
                    "d810-ng Deobfuscation Workbench",
                    ida_kernwin.DP_RIGHT,
                )
                self._render()
            return shown

        def _render(self, ignored: typing.Any = None) -> None:
            del ignored
            sort_index = max(0, min(self.sort_combo.currentIndex(), 4))
            self._catalog_rows = project_catalog_rows(
                self._catalog_entries,
                query=self.search_edit.text(),
                sort_by=self._SORT_KEYS[sort_index],
            )
            self._draft_rows = project_draft_rows(self._draft, self._validation)
            self._draft_by_item = {row.item_id: row for row in self._draft_rows}
            strategy = project_recipe_strategy(self._case, self._catalog_entries)
            states = recipe_action_states(
                self._draft,
                self._validation,
                workbench_current=self._adapter.is_current(self._draft),
                engine_started=self._adapter.engine_started(),
                project_profile_save_available=self._open_project_profile is not None,
            )
            self.context_label.setText(
                f"<b>Function 0x{self._draft.function_ea:X}</b> · Revision {self._draft.revision}"
            )
            count = sum(row.enabled for row in self._draft_rows)
            self.draft_title.setText(
                f"<b>Draft</b> · {count} of {len(self._draft_rows)} enabled · Runs top to bottom"
            )
            if self._validation.satisfied:
                self.validation_label.setText("Preflight passed")
            else:
                self.validation_label.setText(
                    f"Blocked ({len(self._validation.diagnostics)} diagnostic(s))"
                )
            self.strategy_label.setText(strategy.strategy_summary)
            self.strategy_label.setToolTip(strategy.blocked_reason or "")
            self._render_catalog()
            self._render_draft()
            by_id = {state.action_id: state for state in states}
            for action_id, button in self.action_buttons.items():
                state = by_id[action_id]
                button.setText(state.label)
                button.setEnabled(state.enabled)
                button.setToolTip(state.reason)

        def _render_catalog(self) -> None:
            self.catalog_model.removeRows(0, self.catalog_model.rowCount())
            role = _user_role()
            stage_items: dict[str, typing.Any] = {}
            for row in self._catalog_rows:
                stage = stage_items.get(row.workflow_stage.value)
                if stage is None:
                    stage = QtGui.QStandardItem(row.workflow_stage_label)
                    font = stage.font()
                    font.setBold(True)
                    stage.setFont(font)
                    self.catalog_model.appendRow(stage)
                    stage_items[row.workflow_stage.value] = stage
                label = QtGui.QStandardItem(row.label)
                label.setData(row.pass_id, role)
                label.setToolTip(f"{row.label} ({row.pass_id})\n{row.detail}")
                stage.appendRow(label)
                for stage_id in row.stage_children:
                    child = QtGui.QStandardItem(f"stage: {stage_id}")
                    child.setToolTip("Private execution stage owned by this pass")
                    label.appendRow(child)
            self.catalog_tree.expandToDepth(0)
            self.edit_buttons["add"].setEnabled(False)

        def _render_draft(self) -> None:
            selected = self._selected_draft_item_id()
            self.draft_model.removeRows(0, self.draft_model.rowCount())
            role = _user_role()
            selected_index = None
            for model_row, row in enumerate(self._draft_rows):
                items = [
                    QtGui.QStandardItem(str(row.ordinal + 1)),
                    QtGui.QStandardItem("On" if row.enabled else "Off"),
                    QtGui.QStandardItem(row.status.value),
                    QtGui.QStandardItem(row.pass_id),
                ]
                for item in items:
                    item.setData(row.item_id, role)
                    item.setToolTip(
                        row.pass_id
                        + "\n"
                        + ("\n".join(row.diagnostics) or row.config_json)
                    )
                self.draft_model.appendRow(items)
                if row.item_id == selected:
                    selected_index = self.draft_model.index(model_row, 0)
            if selected_index is None and self._draft_rows:
                selected_index = self.draft_model.index(0, 0)
            if selected_index is not None:
                self.draft_tree.setCurrentIndex(selected_index)
            self._draft_selection_changed()

        def _selected_catalog_pass_id(self) -> str | None:
            index = self.catalog_tree.currentIndex()
            if not index.isValid():
                return None
            value = index.sibling(index.row(), 0).data(_user_role())
            return str(value) if value else None

        def _selected_draft_item_id(self) -> str | None:
            index = self.draft_tree.currentIndex()
            if not index.isValid():
                return None
            value = index.sibling(index.row(), 0).data(_user_role())
            return str(value) if value else None

        def _apply_edit(
            self, operation: typing.Callable[[], tuple[typing.Any, typing.Any]]
        ) -> None:
            try:
                self._draft, self._validation = operation()
            except Exception as exc:
                logger.warning("Recipe edit failed: %s", exc)
                self.detail.setPlainText(f"Recipe edit failed: {exc}")
                return
            self._render()

        def _add_pass(self, checked: bool = False) -> None:
            del checked
            pass_id = self._selected_catalog_pass_id()
            if pass_id is not None:
                self._apply_edit(lambda: self._adapter.add_pass(self._draft, pass_id))

        def _remove_pass(self, checked: bool = False) -> None:
            del checked
            item_id = self._selected_draft_item_id()
            if item_id is not None:
                self._apply_edit(
                    lambda: self._adapter.remove_pass(self._draft, item_id)
                )

        def _toggle_pass(self, checked: bool = False) -> None:
            del checked
            item_id = self._selected_draft_item_id()
            row = self._draft_by_item.get(item_id or "")
            if row is not None:
                self._apply_edit(
                    lambda: self._adapter.set_enabled(
                        self._draft,
                        row.item_id,
                        not row.enabled,
                    )
                )

        def _move_pass(self, delta: int) -> None:
            item_id = self._selected_draft_item_id()
            row = self._draft_by_item.get(item_id or "")
            if row is None:
                return
            new_index = row.ordinal + int(delta)
            if 0 <= new_index < len(self._draft_rows):
                self._apply_edit(
                    lambda: self._adapter.reorder_pass(
                        self._draft,
                        row.item_id,
                        new_index,
                    )
                )

        def _edit_options(self, checked: bool = False) -> None:
            del checked
            item_id = self._selected_draft_item_id()
            row = self._draft_by_item.get(item_id or "")
            if row is None:
                return
            if row.pass_id in STATE_MACHINE_NATIVE_PASS_IDS:
                current_threshold = state_cff_minimum_constant_from_config_json(
                    row.config_json
                )
                text, accepted = QtWidgets.QInputDialog.getText(
                    self.parent,
                    "State CFF minimum constant",
                    "Minimum accepted state value (decimal or 0x-prefixed):",
                    text=f"0x{current_threshold:X}",
                )
                if not accepted:
                    return
                try:
                    options = parse_state_cff_minimum_constant(str(text))
                except ValueError as exc:
                    self.detail.setPlainText(f"Invalid state-CFF options: {exc}")
                    return
                self._apply_edit(
                    lambda: self._adapter.replace_state_cff_options(
                        self._draft,
                        options.min_state_constant,
                    )
                )
                return
            current = json.loads(row.config_json).get("options", {})
            text, accepted = QtWidgets.QInputDialog.getMultiLineText(
                self.parent,
                f"Structured options for {row.pass_id}",
                "JSON object:",
                json.dumps(current, indent=2, sort_keys=True),
            )
            if not accepted:
                return
            try:
                options = json.loads(str(text))
                if not isinstance(options, dict):
                    raise ValueError("options must be a JSON object")
            except (json.JSONDecodeError, ValueError) as exc:
                self.detail.setPlainText(f"Invalid structured options: {exc}")
                return
            if enables_dangerous_executable_readonly(
                row.pass_id,
                current,
                options,
            ):
                try:
                    yes = QtWidgets.QMessageBox.StandardButton.Yes
                    no = QtWidgets.QMessageBox.StandardButton.No
                except AttributeError:
                    yes = QtWidgets.QMessageBox.Yes
                    no = QtWidgets.QMessageBox.No
                response = QtWidgets.QMessageBox.question(
                    self.parent,
                    "Confirm VERY DANGEROUS operation",
                    "This can treat code or unresolved bytes in executable "
                    "read-only memory as constant data on any architecture. "
                    "It can produce incorrect decompilation. Enable it anyway?",
                    yes | no,
                    no,
                )
                if response != yes:
                    return
            self._apply_edit(
                lambda: self._adapter.replace_options(
                    self._draft,
                    row.item_id,
                    options,
                )
            )

        def _reset(self, checked: bool = False) -> None:
            del checked
            self._apply_edit(lambda: self._adapter.reset())

        def _analyze(self, checked: bool = False) -> None:
            del checked
            try:
                self._validation = self._adapter.analyze(self._draft)
            except Exception as exc:
                self.detail.setPlainText(f"Analyze recipe failed: {exc}")
                return
            self._render()

        def _apply_once(self, checked: bool = False) -> None:
            del checked
            result = self._adapter.apply_once(self._draft, self._validation)
            self.detail.setPlainText(result.message)
            if (
                should_accept_recipe_result(self._draft, result)
                and result.refresh_requested
            ):
                if self._refresh_workbench is not None:
                    self._refresh_workbench()
                self._render()

        def _save_function(self, checked: bool = False) -> None:
            del checked
            result = self._adapter.save_function(self._draft, self._validation)
            self.detail.setPlainText(result.message)
            if (
                should_accept_recipe_result(self._draft, result)
                and result.refresh_requested
            ):
                if self._refresh_workbench is not None:
                    self._refresh_workbench()
                self._render()

        def _save_project(self, checked: bool = False) -> None:
            del checked
            if self._open_project_profile is not None:
                self._open_project_profile(self._draft)

        def _catalog_selection_changed(
            self,
            current: typing.Any = None,
            previous: typing.Any = None,
        ) -> None:
            del current, previous
            pass_id = self._selected_catalog_pass_id()
            row = next(
                (item for item in self._catalog_rows if item.pass_id == pass_id),
                None,
            )
            self.edit_buttons["add"].setEnabled(row is not None)
            self.raw_options.hide()
            self.detail.setPlainText(
                f"{row.pass_id} · {row.summary}\n{row.detail}"
                if row
                else "Select a pass to add it to the draft."
            )

        def _draft_selection_changed(
            self,
            current: typing.Any = None,
            previous: typing.Any = None,
        ) -> None:
            del current, previous
            row = self._draft_by_item.get(self._selected_draft_item_id() or "")
            if self.raw_options.parentWidget() is not None:
                self.raw_options.setVisible(row is not None)
            for key in ("remove", "toggle", "options"):
                self.edit_buttons[key].setEnabled(row is not None)
            self.edit_buttons["up"].setEnabled(row is not None and row.ordinal > 0)
            self.edit_buttons["down"].setEnabled(
                row is not None and row.ordinal + 1 < len(self._draft_rows)
            )
            if row is None:
                self.detail.setPlainText("Select an available pass to start a draft.")
                return
            self.edit_buttons["toggle"].setText("Disable" if row.enabled else "Enable")
            diagnostics = "\n".join(row.diagnostics) or "No preflight diagnostics"
            self.detail.setPlainText(
                row.config_json
                if self.raw_options.isChecked()
                else f"{row.label} · {row.status.value}\n{diagnostics}\n"
                f"{recipe_option_summary(row.config_json)}"
            )

else:

    class WorkbenchRecipePanel:
        def __init__(self, *args: typing.Any, **kwargs: typing.Any) -> None:
            del args, kwargs
            raise ImportError("WorkbenchRecipePanel requires IDA Pro")


__all__ = ["IDA_AVAILABLE", "WorkbenchRecipePanel"]
