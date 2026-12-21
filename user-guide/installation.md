# Installation and compatibility

The 1.0.0 wheels require IDA Pro 9.x, a Hex-Rays decompiler for the architecture you analyze,
and IDAPython running CPython 3.11–3.13. To check the interpreter IDA
actually uses, run this in the IDAPython console.

```python
import sys
print(sys.version)
print(sys.executable)
```

## Install with HCLI

Close IDA. Run `hcli ida python doctor` and confirm the IDA directory and
Python version. If HCLI cannot find IDA, select it with
`hcli ida set-default "/path/to/IDA"`. If the doctor reports that IDA needs a
virtual environment, run `hcli ida python create-environment`, follow the
prompts and run the doctor again. On macOS, start IDA from the configured
shell if Finder does not inherit `IDAPYTHON_VENV_EXECUTABLE`.

### Version 1.0.0 on macOS ARM64

With HCLI 0.26.3, IDA 9.4 and CPython 3.13.5, a clean install reported
success but failed at startup. The plugin imports `z3`. Install it in
IDA’s environment using the range from D-810’s speedup installer.

```sh
hcli plugin install https://github.com/w00tzenheimer/d810-ng/archive/refs/tags/v1.0.0.zip
hcli ida python exec -- -m pip install "z3-solver>=4.13,<4.15.5"
```

The wheel also omitted `conf/semantic_route_oracles`. If that directory
is missing, copy it from the matching 1.0.0 plugin archive. From the IDA
user directory shown by the doctor, run these commands in a POSIX shell.
The copy stops if the destination already exists. Reinstalling the wheel
may remove these files.

```sh
cd plugins/d810-ng
hcli ida python exec -- -c "from pathlib import Path; import d810, shutil; shutil.copytree(Path('src/d810/conf/semantic_route_oracles'), Path(d810.__file__).parent / 'conf/semantic_route_oracles')"
```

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
checkout. See the [source installation notes](https://github.com/w00tzenheimer/d810-ng/blob/v1.0.0/README.md#install-from-source)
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
