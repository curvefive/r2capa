# Changelog

## Unreleased

### Fixed

- Resolve current-function analysis from interior addresses and detached basic blocks, and report
  addresses outside recovered functions instead of silently analyzing an empty function set.
- Detect loops in large control-flow graphs without exhausting Python's recursion limit.
- Preserve zero base, function, basic-block, and instruction addresses when reading r2 JSON.
- Stop emitting `offset` features for frame, RIP-relative, and absolute memory operands, and
  `number`/`offset` features for `add`/`sub` stack adjustments.
- Stop reporting `peb access` for segment offsets that merely begin with `0x30`/`0x60`.
- Read operand details from `aoj`, since radare2 6.2's `pdfj` omits `opex`; `number`, `offset`,
  operand, and `nzxor` features previously never fired on real binaries.
- Stop emitting `number` features for call and jump targets.
- Drop the empty-module `.name` API/import variant for ELF and Mach-O imports.
- Stop reporting `nzxor` for `xor reg, reg` zeroing, and cover `pxor`/`xorps`/`xorpd`.
- Keep `offset` features on indirect calls and jumps, such as `call [rbx + 0x18]`.
- Undo r2's string escaping so rules match strings containing backslashes or control characters.
- Resolve APIs called through import jump thunks and x64 import tail jumps.
- Emit negative immediates as unsigned values, and skip immediates that are mapped addresses.
- Collect 256 bytes of referenced data instead of 32, so long `bytes` rules can match, and stop
  reading import table slots as data or as indirect calls.
- Resolve ELF imports called directly through the GOT (`-fno-plt`), and stop placing imports
  without a known address at address zero or a file offset.
- Emit the Android OS feature, and accept zero-padded decimal addresses in `r2capaf`.
- Emit `number` features for `lea reg, [reg + n]`, matching capa's other backends.

### Added

- Initial radare2-backed capa static feature extractor.
- Native `r2capa` core command wrapper and r2pipe worker.
- ResultDocument JSON, verbose rendering, current-function filtering, feature export, and r2 flags.
- Regression, formatting, typing, packaging, and native-plugin CI.
- Animated terminal demo, contribution guidance, and private vulnerability reporting policy.
