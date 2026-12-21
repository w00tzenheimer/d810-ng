# Projects, comparisons and recipes

A project supplies the passes for ordinary decompilation. A recipe lets you
try a different set on one function. Choose the scope before changing any
options.

| What you want to do | Control | What happens next |
| --- | --- | --- |
| Inspect the current result | **Compare** | Read the Native and D810 tabs for this function. |
| Try a change once | **Recipe → Apply once** | Run the draft for one decompilation. |
| Reuse a function-specific change | **Save for Deobfuscate This** | Invoke **Deobfuscate this function** from pseudocode. |
| Change ordinary F5 behaviour | **Edit pipeline...** | Save a project file, then select it under **Config**. |

## Read the workbench

Open a pseudocode window, right-click and choose **d810-ng → Deobfuscation
workbench...**. If you have several windows open, check the function address
and project at the top before running anything.

[![The workbench for combine with no validated strategy and Compare and Recipe on the bottom row](images/evidence.png)](images/evidence.png)

The **Attack** row in this capture says `ollvm_flat` with confidence
`0.80`. This is the [small C helper](first-session.md) compiled with plain
Clang. We didn't flatten it. Treat that row as a suggestion. The workflow
below it says **No validated strategy is selected**. Both fields can have
those values while an arithmetic pass successfully simplifies a function.

- **Compare** captures a fresh Hex-Rays decompilation with D-810 suppressed
  and compares it with the current D-810 pseudocode. Check that both
  artifacts are current before comparing their text.
- **Refresh** updates the workbench. Filter the evidence list to narrow the
  rows, then select an item to inspect its details.
- **Build Deobfuscator** and **Deobfuscate Function** belong to the strategy
  workflow. A disabled execution button is expected without a validated
  strategy. You can still use **Compare** and **Recipe**.
- **IDB preparation** is separate. Save a copy of the database before using
  controls that change it. **Preview** lets you inspect preparation first.
  Stopping the plugin doesn't roll back database edits.

## Try one change on one function

Select **Recipe**. Search **Available passes** by name or transform. Select a
pass and choose **Add to draft** to append it. **Draft** runs from top to
bottom. In a [narrow dock](images/narrow.png) it appears below the catalog.

Select a draft row to see its diagnostics and option counts. **Show JSON**
reveals the exact configuration. Here the search is narrowed to `mba` and
the selected draft pass is `mba-simplify`.

[![Recipe Composer with the catalog filtered to mba and mba-simplify selected in the ordered draft](images/compose.png)](images/compose.png)

1. In **Draft**, select `mba-simplify` and choose **Disable**.
   Filtering the catalog alone leaves the draft unchanged.
2. Select **Analyze recipe**. Read any preflight diagnostics. A ready draft
   can run, but only a decompilation tells you what it changes.
3. Select **Apply once** and inspect the return expression. Try the
   [addition example](first-session.md) with and without that pass.
   **Reset to effective pipeline** returns the draft to its starting point.
4. To keep a useful draft, choose **Save for Deobfuscate This**. In the
   pseudocode context menu use **d810-ng → Deobfuscate this function**.
   The saved recipe runs once and the project is restored. Pressing **F5**
   still uses the active project.

The saved recipe belongs to a database, project name and function address.
If the function bytes change, review the stale recipe and save it again.
See [function recipe storage and validation](https://github.com/w00tzenheimer/d810-ng/blob/v1.0.0/docs/features/function-recipes.md).

## Edit a project

Use **Edit pipeline...** in the configuration panel. When prompted, choose
a new JSON filename so the original remains available. The editor below
shows a copy of the instruction-only project with the second pass selected.

[![Config v2 project editor showing constant-simplification, mba-simplify and jump-fixer in execution order](images/builder.png)](images/builder.png)

Use **Add pass...** or **Remove** to change membership. **Move up** and
**Move down** change execution order. Select **Open in editor...** to
inspect the selected pass. Save, then check the filename and order in the
configuration panel before decompiling again.

If a bundled profile has unexpected settings, check for a same-name file
under `cfg/d810` in the IDA user directory. A local copy takes precedence.
See [upgrading older projects](upgrade.md) before moving any files.

## When reporting a difference

Record the IDA and Python versions, project filename, pass order, function
address and the exact action you used. Include both pseudocode views if you
can share them. Check **Export evidence** output for private information
before attaching it to a [report](support.md).
