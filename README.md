[![d810-ng tests](https://github.com/w00tzenheimer/d810-ng/actions/workflows/python.yml/badge.svg)](https://github.com/w00tzenheimer/d810-ng/actions/workflows/python.yml)

# D-810 ng

[Install](#installation) · [First session](user-guide/first-session.md) · [Workbench](user-guide/workbench.md) · [Headless Python](HEADLESS.md) · [Technical reference](REFERENCE.md)

D-810 ng simplifies Hex-Rays microcode during decompilation in IDA Pro.
It can fold constants, simplify mixed Boolean-arithmetic expressions and
recover the control flow of functions that use a dispatcher.

## What changed in this function?

| Native Hex-Rays | D-810 ng 1.0.0 |
| --- | --- |
| [![Native comparison tab showing XOR plus twice the AND](user-guide/images/native.png)](user-guide/images/native.png) | [![D810 comparison tab showing a single addition](user-guide/images/simplified.png)](user-guide/images/simplified.png) |

Both versions have four lines. The change is in the return expression.

```c
// Native
return (a1 ^ a2) + 2 * (a1 & a2);

// D810
return a1 + a2;
```

XOR adds without carrying. Twice the AND supplies the missing carries.
In this IDA 9.4 run, the instruction-only project applied
`Add_HackersDelightRule_2` once at `MMAT_CALLS`.
[Compile the example and compare both views](user-guide/first-session.md).

## Installation

D-810 ng targets IDA Pro 9.x with Hex-Rays and **Python 3.11 or later**.
For IDA Home, 1.0.2 adds a [decompiler lookup fallback](https://github.com/w00tzenheimer/d810-ng/pull/42) contributed by [GeoSn0w](https://github.com/GeoSn0w). Verification on Home 9.4 ARM64 is pending.

The 1.0.4 wheels cover CPython 3.11 through 3.13.
Run `hcli ida python doctor` to check the environment IDA uses.

```sh
hcli plugin install https://github.com/w00tzenheimer/d810-ng/archive/refs/tags/v1.0.4.zip
```

Already using an earlier 1.0 release? Add `--upgrade` after `install`. Restart IDA.
The [installation guide](user-guide/installation.md#install-with-hcli)
covers environment setup and startup checks.

If you have 0.6.x projects, [back them up and migrate them to Config v2](user-guide/upgrade.md)
before upgrading. The [0.6.7 README](https://github.com/w00tzenheimer/d810-ng/blob/v0.6.7/README.md)
covers the previous release.

### Install from source

Follow the [source build instructions](REFERENCE.md#install-from-source)
for an editable checkout, compiler requirements and native extension checks.
The [optional e-graph provider](REFERENCE.md#dsl-and-rule-verification) is
packaged separately as `d810-egglog`.

### Cython speedups

Thanks to [Mahmoud Abdelkader (@mahmoudimus)](https://mahmoudimus.com) for
D-810’s Cython speedups. The native modules accelerate AST processing and
pattern matching. Mahmoud describes the approach in
[IDA Pro and Cython: Super-charging the Work-horse of Reverse Engineering](https://mahmoudimus.com/blog/2025/08/ida-pro-and-cython-super-charging-the-work-horse-of-reverse-engineering/).

## Using D-810 ng

1. Save a copy of the IDB. With D-810 stopped, press **F5** on a function
   to see the original pseudocode.
2. Press **Ctrl+Shift+D**. Under **Config**, choose
   `default_instruction_only.json`. If the indicator is red, click **Start**.
3. Refresh the function. Right-click in pseudocode and choose
   **d810-ng → Deobfuscation workbench... → Compare**.

[![Running instruction-only project with three ordered passes](user-guide/images/project.png)](user-guide/images/project.png)

The configuration panel shows what can run. **Compare** shows what changed.
Use **Stop** to disable the hooks. This first example needs no IDB preparation.

### One function or the whole project?

| Goal | Where to go |
| --- | --- |
| Try a pass on the current function | **Recipe → Analyze recipe → Apply once** in the workbench |
| Keep that choice for this function | **Save for Deobfuscate This**, then invoke **Deobfuscate this function** in pseudocode |
| Change the pipeline used by ordinary F5 | **Edit pipeline...** in the configuration panel. Save a new project and select it. |
| Run the same project from Python | [Headless API and lifecycle](HEADLESS.md) |

[![Recipe Composer filtered to MBA passes, with an ordered draft and pass details below](user-guide/images/compose.png)](user-guide/images/compose.png)

[Walk through the workbench](user-guide/workbench.md) to inspect evidence,
edit a draft and decide what to save. A saved recipe runs on explicit request.
Ordinary **F5** continues to use the project.

## Documentation

- [User guide](user-guide/index.md) and [hosted documentation](https://w00tzenheimer.github.io/d810-ng/)
- [Pass catalog](REFERENCE.md#features-overview), [bundled projects](REFERENCE.md#config-v2-bundled-projects) and [architecture](REFERENCE.md#architecture)
- [Diagnostics](REFERENCE.md#diagnostics--cli-tools), [testing](REFERENCE.md#running-tests) and [adding a pass](REFERENCE.md#adding-a-config-v2-pass-with-gui-support)
- [Project migration](migrate_v1_to_v2.md) and [1.0.4 release notes](user-guide/releases/1.0.4.md)

Build the guide from a clean checkout with
`uvx --from mkdocs==1.6.1 mkdocs build --strict --site-dir .tmp/docs-preview`.
Maintainers can publish the verified guide with
`uvx --from mkdocs==1.6.1 mkdocs gh-deploy --strict --site-dir .tmp/docs-preview`.
GitHub Pages serves the generated site from `gh-pages`.

## Commercial support and sponsorship

Thanks to [RubberDucking](https://rubberducking.xyz/) for sponsoring our work
and partially funding D-810 ng development.

We offer commercial support and sponsored development for D-810 ng.
Contact [the maintainers](mailto:mabdelkader@gmail.com) to discuss a
commercial engagement or sponsoring ongoing maintenance and feature work.

## D-810? What's that?

The name **D-810** is a wordplay on "deobfuscation", as illustrated by the mapping below:

```text
D E O B F U S C A T I O N
▲ ▲             ▲ ▲     ▲
│ │             │ │     │
D └───── 8 ─────┘ └─10──┘
```

## Licenses

D-810 ng is licensed under the GNU Affero General Public License v3.0.
See [LICENSE](LICENSE) for the license text.

## Authors

See [AUTHORS](AUTHORS.md) for the list of contributors to the project.

## Acknowledgement

Rolf Rolles for the huge work he has done with his [HexRaysDeob plugin](https://github.com/RolfRolles/HexRaysDeob) and all the information about Hex-Rays microcode internals described in his [blog post](https://www.hex-rays.com/blog/hex-rays-microcode-api-vs-obfuscating-compiler/). We are still using some part of his plugin in D-810.

Dennis Elser for the [genmc plugin](https://github.com/patois/genmc) plugin which was very helpful for debugging D-810 errors.

A special thank you to [Boris Batteux](https://gitlab.com/borisbatteux) for this great plugin!
