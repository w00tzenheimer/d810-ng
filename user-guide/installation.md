# Installation and compatibility

You need IDA Pro, a Hex-Rays decompiler for the architecture you analyze,
and IDAPython running Python 3.11 or later. To check the interpreter IDA
actually uses, run this in the IDAPython console.

```python
import sys
print(sys.version)
print(sys.executable)
```

## Install with HCLI

When the 1.0 release is available in the Hex-Rays community repository,
install it with HCLI and restart IDA.

```sh
hcli plugin install d810-ng
```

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
checkout. See the [source installation notes](https://github.com/w00tzenheimer/d810-ng/blob/47add7e8a6aba43696b98ea23aa318d11b470a57/README.md#install-from-source)
for the compiler and SDK setup. Restart IDA after changing the installation.
