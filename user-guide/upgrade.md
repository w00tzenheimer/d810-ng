# Upgrade from 0.6.x

D-810 ng 1.0 loads projects in Config v2. A v2 project has a non-empty
`additional_configuration.pipeline_v2` list. Enable the bundled v2 profile
if you used a stock 0.6.x project. Custom projects using `ins_rules` or
`blk_rules` need offline migration or review before 1.0 can use them.

1. Find IDA's user directory by running `ida_diskio.get_user_idadir()` after
   importing `ida_diskio` in the IDAPython console. The active D-810 project
   files live under `cfg/d810` inside that directory.
2. Close IDA and back up the project directory to a location outside
   `cfg/d810`. Keep your previous installation available for rollback.
3. If you have an unchanged copy of a stock project in `cfg/d810`, move it
   outside the active directory after backing it up. A same-name user file
   takes precedence over the new bundled profile. Apply this step only to
   copies you have verified are unchanged.
4. For each custom project, use the migration tool from the source tree for
   the exact 1.0 build you plan to install. Write the converted project to a
   separate file.

   ```sh
   python tools/migrations/migrate_project_config_v2.py \
     /path/to/old-project.json --output /path/to/converted-project.json
   ```

5. Review the converted pipeline before replacing any active project files.
   If the migrator refuses a rule bundle or option, keep the original and
   use the reported JSON path to review or rebuild that part of the project.
6. Upgrade the HCLI installation to 1.0.0.

   ```sh
   hcli plugin install --upgrade https://github.com/w00tzenheimer/d810-ng/archive/refs/tags/v1.0.0.zip
   ```

7. Complete the [1.0.0 Z3 and configuration checks](installation.md#version-100-on-macos-arm64), then reopen IDA and validate the converted project on a copy of a representative
   database. To roll back, restore the 0.6.x plugin and its original project
   directory.

See the [full migration guide](https://github.com/w00tzenheimer/d810-ng/blob/v1.0.0/migrate_v1_to_v2.md)
for auditing stock overrides, previewing changes, and replacing files on
macOS, Linux, and Windows.
