# Contributing

## Development loop

```bash
git clone https://github.com/tinkworks/spectra.git
cd spectra
make build
make test
```

After any change, before sending a PR:

```bash
make ci      # clippy + cargo-deny + tests + fmt + core-boundary + docs
```

## Code style

The Rust workspace's rules are in [AGENTS.md](https://github.com/tinkworks/spectra/blob/main/AGENTS.md)
and [the Rust port design](../design/rust-port.md). In short:

- Standard library first; a new dependency goes in the root `[workspace.dependencies]` with
  `default-features = false` and must pass `cargo deny check`.
- Time, environment, subprocesses and the filesystem go through the seams in `spectra_base`
  (`clock`, `env`, `proc`, `fs`); `clippy.toml` denies the direct std calls.
- `unsafe` only in `kae-spectra-sys` (`crates/sys`).
- App-inspection logic lives in `crates/macos/src/detect/`. Per-collector functions are short
  and single-purpose; a new sub-detection adds its own function rather than overloading an
  existing one, and its result is a new field, not new behavior on an existing one. The schema
  in [../reference/result-schema.md](../reference/result-schema.md) documents the contract.

## Adding detection for a new framework

1. Pick the layer it belongs to (see
   [../detection/overview.md](../detection/overview.md)).
2. Implement the matcher in the matching function in `crates/macos/src/detect.rs`:
   - Layer 1 → `classify_by_bundle_markers`
   - Layer 2 → `classify_by_linked_libs`
   - Layer 3 → `classify_by_strings` and/or `scan_binary_markers`
3. Add an entry to the framework signal table in
   [../detection/frameworks.md](../detection/frameworks.md).
4. Write a synthetic-bundle test (see
   [testing.md](testing.md)).

## Adding metadata or live-state collectors

1. Add the field(s) to the inspection result (or a nested struct), with its JSON name and
   `omitempty` behavior through `spectra_base::gojson`.
2. Implement the collector as its own function taking the injected seams.
3. Wire it into the detector.
4. Add a verbose-mode printer line in `print_meta` in `crates/cli/src/inspect.rs`.
5. Document it in `docs/inspection/<name>.md` and link it from the
   index.
6. Update the schema doc in `docs/reference/result-schema.md`.

## Documentation rules

- A new or changed CLI command is documented on its own page,
  `docs/operations/cli/<command>.md`. Add a row to the command table in
  `docs/operations/cli.md` and a nav line in `mkdocs.yml`.
- Each subsystem gets a markdown page under the matching
  `docs/<area>/` subdirectory.
- New pages must be added to `mkdocs.yml` nav; the
  `validate_mkdocs_nav.sh` script catches orphans.
- Internal links use markdown link syntax; lychee verifies they
  resolve. See [docs.md](docs.md) for the validation pipeline.
- Don't write planning or commentary docs. Living docs only.

## Commits

- Conventional Commit prefixes: `feat:`, `fix:`, `refactor:`,
  `test:`, `docs:`, `chore:`.
- Reference the user-visible change, not the code mechanics.
- One concern per commit.

## What "done" means for a contribution

- Code change passes `make ci`.
- Documentation updated (matching the rules above).
- `scripts/validate_mkdocs_nav.sh` passes (no orphan or missing
  doc files).
- `scripts/lychee/validate_lychee.sh` passes (no broken internal
  links).
- New behavior has a test.
