# Installation and compatibility

The 1.0.2 wheels require IDA 9.x, a Hex-Rays decompiler for the architecture you analyze,
and IDAPython running CPython 3.11–3.13. To check the interpreter IDA
actually uses, run this in the IDAPython console.

```python
import sys
print(sys.version)
print(sys.executable)
```

IDA Home uses different decompiler names. Version 1.0.2 tries those names on demand. Verification on Home 9.4 ARM64 is pending.

## Install with HCLI

Close IDA. Run `hcli ida python doctor` and confirm the IDA directory and
Python version. If HCLI cannot find IDA, select it with
`hcli ida set-default "/path/to/IDA"`. If the doctor reports that IDA needs a
virtual environment, run `hcli ida python create-environment`, follow the
prompts and run the doctor again. On macOS, start IDA from the configured
shell if Finder does not inherit `IDAPYTHON_VENV_EXECUTABLE`.

### Version 1.0.2

```sh
hcli plugin install https://github.com/w00tzenheimer/d810-ng/archive/refs/tags/v1.0.2.zip
```

For an existing 1.0.0 or 1.0.1 installation, use `hcli plugin install --upgrade`
with the same URL. Version 1.0.2 installs Z3 automatically and bundles
the configuration files missing from 1.0.0. You can skip the old manual
copy and solver installation steps.

Restart IDA and open the plugin with **Ctrl+Shift+D**. Check the output
for **D-810 ready to deobfuscate**. A **Speedups enabled** title can
appear before project loading fails. Try the [first session](first-session.md)
with `default_instruction_only.json`.

HCLI installs the plugin and resolves the matching version of `d810-ng` from
PyPI into IDA's Python environment. The managed installer requires a
compatible native wheel. Check the files on
[PyPI](https://pypi.org/project/d810-ng/#files) for your version before
changing interpreters or trying another installation method.

The release workflow targets CPython 3.11–3.13 on Linux x86-64, Windows
x86-64, and macOS x86-64 and ARM64. The automated IDA system tests target
IDA 9.4. An [open report](https://github.com/w00tzenheimer/d810-ng/issues/72)
tracks a crash when opening an Android APK with D-810 ng enabled in IDA 9.5.
Use a copy of your database when checking a new IDA or Python combination.

For HCLI setup and commands, see the
[Hex-Rays Plugin Manager guide](https://hcli.docs.hex-rays.com/user-guide/plugin-manager/).

## Install from source

For development or when testing a release candidate from source, clone or
symlink the checkout into IDA's user plugins directory. Install it using
the Python interpreter configured for IDAPython.

```sh
python -m pip install -e .
python -m d810.speedups.install
```

The second command builds and verifies native speedups for the editable
checkout. See the [source installation notes](https://github.com/w00tzenheimer/d810-ng/blob/v1.0.2/README.md#install-from-source)
for the compiler and SDK setup. Restart IDA after changing the installation.

## Check the installation in IDA

Open a database, confirm **F5** produces pseudocode, then press
**Ctrl+Shift+D**. Look for the configuration panel and a project name
in **Config**. Check the version printed in the IDA output window.

If the title says **SPEEDUPS UNAVAILABLE**, the native extensions did
not load. A source checkout can still display the UI in this state.
For an HCLI installation, check the wheel against the interpreter and
architecture used by IDA. A working Python in your terminal alone doesn't
confirm the IDA environment.

Continue to [your first comparison](first-session.md).
