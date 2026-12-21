"""Run on a fresh three-pass default_instruction_only draft in IDA."""


def check_recipe_dock(panel, process):
    from d810.qt_shim import QtCore

    window = panel.parent.window()
    selected = panel._selected_draft_item_id()
    row = panel._draft_by_item[selected]
    assert panel.panes.orientation() == QtCore.Qt.Orientation.Horizontal
    assert row.config_json not in panel.detail.toPlainText()
    panel.raw_options.click()
    assert row.config_json in panel.detail.toPlainText()
    panel.raw_options.click()
    panel.search_edit.clear()
    assert panel._selected_draft_item_id() == selected
    window.resize(540, 790)
    process()
    assert panel.parent.width() <= 540
    assert panel.panes.orientation() == QtCore.Qt.Orientation.Vertical
    for width, height in ((540, 650), (770, 680), (790, 680), (540, 790)):
        window.resize(width, height)
        process()
        assert panel.parent.width() <= width
        orientation = QtCore.Qt.Orientation
        expected_layout = (
            orientation.Vertical if width < 780 else orientation.Horizontal
        )
        assert panel.panes.orientation() == expected_layout, width
        for tree in (panel.catalog_tree, panel.draft_tree):
            assert tree.uniformRowHeights() and tree.alternatingRowColors()
            assert tree.viewport().height() >= tree.fontMetrics().height() * 4
            assert tree.viewport().height() >= tree.fontMetrics().height() * 2, (
                width,
                tree.viewport().size(),
            )
        for button in (*panel.edit_buttons.values(), *panel.action_buttons.values()):
            rect = button.rect().translated(button.mapTo(panel.parent, QtCore.QPoint()))
            assert panel.parent.rect().contains(rect), (width, button.text(), rect)
            assert (
                button.isVisible()
                and button.width() >= button.minimumSizeHint().width()
            ), button.text()
    for expected in (False, True):
        panel.edit_buttons["toggle"].click()
        process()
        assert panel._selected_draft_item_id() == selected
        assert panel._draft_by_item[selected].enabled is expected
    window.resize(1100, 620)
    process()
    assert panel.panes.orientation() == QtCore.Qt.Orientation.Horizontal
