# D-810 ng for Hex-Rays

D-810 ng runs passes on Hex-Rays microcode as IDA decompiles a function.
It can simplify arithmetic, propagate constants and recover control flow
from flattened dispatchers.

## What changed in this function?

The same function is open in both tabs of the IDA 9.4 comparison dialog.
The original expression computes an addition with XOR, AND and a multiply.
The instruction-only project reduces it to `a1 + a2`.

| Native Hex-Rays | D-810 ng 1.0.0 |
| --- | --- |
| [![Native return expression](images/native.png)](images/native.png) | [![Simplified addition](images/simplified.png)](images/simplified.png) |

[Reproduce this comparison](first-session.md) with a small C program.
Select a screenshot to view it at full size.

## Where to start

- **New installation** — [Check the Python and IDA requirements](installation.md).
- **One function needs different passes** — [Try a recipe](workbench.md#try-one-change-on-one-function) without changing ordinary F5.
- **Several functions need the same change** — [Edit a project](workbench.md#edit-a-project).
- **Coming from 0.6.x** — [Back up and migrate your projects](upgrade.md).
- **Working without the GUI** — [Use the headless Python API](https://github.com/w00tzenheimer/d810-ng/blob/v1.0.2/HEADLESS.md).

[Release notes](releases/1.0.2.md) · [Support and sponsorship](support.md) ·
[GNU Affero General Public License v3.0](https://github.com/w00tzenheimer/d810-ng/blob/main/LICENSE)
