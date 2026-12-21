# Your first comparison

Start with a function whose answer you know. This one adds two unsigned
integers. Its spelling makes it easy to see whether a pass ran.

## Make a small input

Save this as `combine.c`. You can also follow the same steps on a copy of
an existing IDB. You need a Hex-Rays decompiler for the input architecture.

```c
unsigned combine(unsigned a, unsigned b) {
    return (a ^ b) + 2 * (a & b);
}

int main(int argc, char **argv) {
    return combine(argc, 3);
}
```

On macOS, compile with optimizations off so the compiler leaves the expression
for Hex-Rays to find.

```sh
clang -O0 combine.c -o combine
```

Open the executable in IDA and wait for analysis to finish. Find `combine`
(or `_combine`) in **Functions**. Press **F5** before starting D-810.
If the plugin is already running, select **Stop** and refresh the pseudocode.

## Choose the project

1. Press **Ctrl+Shift+D** to open **D-810 Configuration**. Activating the
   plugin can also start the current project. Check the indicator.
2. Open **Config** and select `default_instruction_only.json`. The pass
   list should include **Simplify constants**, **Mba simplify** and **Jump fixer**.
3. If the indicator is red, select **Start**. Green means the engine is
   running. Refresh the same function with **F5**.

[![The active three-pass project in IDA](images/project.png)](images/project.png)

The number next to **Mba simplify** counts transforms selected in the
project. It doesn't tell you how many changed this function.

## Compare the two results

Right-click inside the pseudocode and choose **d810-ng → Deobfuscation
workbench...**. Check the function and project at the top. Select **Compare**
at the bottom. Switch between **Native** and **D810** in the dialog.

| Native | D810 |
| --- | --- |
| [![Hex-Rays shows XOR plus twice the AND](images/native.png)](images/native.png) | [![D-810 shows a single addition](images/simplified.png)](images/simplified.png) |

On IDA 9.4 for macOS with D-810 ng 1.0.0, both views showed four lines.
The line count misses the interesting bit.

```c
// Native
return (a1 ^ a2) + 2 * (a1 & a2);

// D810
return a1 + a2;
```

XOR adds each bit without carrying. AND finds the positions where both
bits are set. Doubling that value moves each carry one place to the left.
Adding the two parts gives the original sum, including unsigned wraparound.

In this run the log recorded one application of `Add_HackersDelightRule_2`
at `MMAT_CALLS`. The 18-character reduction in the dialog is a description
of the rendered text. The identity above is why the rewrite is valid.

## If both tabs look alike

- If **Native** already shows addition, the compiler or Hex-Rays simplified
  it first. Check the build flags and that you opened the helper, not `main`.
- If both tabs still show XOR, check the active project, engine indicator
  and pseudocode address. Refresh the decompilation before comparing again.
- If **Compare** cannot get a current result, reopen the workbench from
  the pseudocode view for that function. Check the status of each tab.

Select **Stop** to disable the hooks for subsequent decompilations.
This example needs no database preparation. For a single-function experiment,
continue to [the workbench and recipe editor](workbench.md).
