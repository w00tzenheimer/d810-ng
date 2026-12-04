# First session in IDA

1. Save a copy of your IDA database and open a function that Hex-Rays can
   decompile. Generate its pseudocode once so you have a baseline.
2. Open D-810 ng with **Ctrl+Shift+D**. Select
   `default_instruction_only.json` to start with expression simplifications.
3. Select **Start** and decompile the same function again. Compare the
   pseudocode with the baseline.
4. Use the plugin's stop control when you want to decompile with its hooks
   disabled.

## Configure a project

A project runs an ordered list of passes. Start from a bundled profile and
save a new project if you need different passes or options. Passes are
identified by stable IDs such as `mba-simplify` or `constant-simplification`.
Select a dispatcher recovery profile when the function exhibits the
corresponding flattening pattern.

## Try a recipe on one function

1. Open the **d810-ng Deobfuscation Workbench** for the function and select
   **Recipe**.
2. Configure the passes and select **Analyze recipe** to check your changes.
3. Use **Apply once** to compare the result. Use **Save for Deobfuscate This**
   to keep the recipe for this function.

**Deobfuscate This** runs the saved recipe for one decompilation and restores
the active project afterward. Ordinary F5 uses the active project's passes.

For script-driven decompilation, see the
[headless API](https://github.com/w00tzenheimer/d810-ng/blob/47add7e8a6aba43696b98ea23aa318d11b470a57/HEADLESS.md).
