## Plaso (Plaso Langar Að Safna Öllu) - super timeline all the things

Plaso (Plaso Langar Að Safna Öllu), or *super timeline all the things*, is a
Python-based engine used by several tools for automatic creation of timelines.
Plaso default behavior is to create super timelines but it also supports
creating more [targeted timelines](http://blog.kiddaland.net/2013/02/targeted-timelines-part-i.html).

These timelines support digital forensic investigators/analysts, to correlate
the large amount of information found in logs and other files found on an
average computer.

### A longer version

The initial purpose of Plaso was to collect all timestamped events of interest 
on a computer system and have them aggregated in a single place for computer 
forensic analysis (aka Super Timeline).

However Plaso has become a framework that supports:

* adding new parsers or parsing plug-ins;
* adding new analysis plug-ins;
* writing one-off scripts to automate repetitive tasks in computer forensic analysis or equivalent.

And is moving to support:

* adding new general purpose parses/plugins that may not have timestamps associated to them;
* adding more analysis context;
* tagging events;
* allowing more targeted approach to the collection/parsing.

### Rust Accelerator (`plasoRust`)

This fork adds an optional PyO3 Rust acceleration module (`_plaso_rust`) that speeds up
storage writes, JSON serialization, `zlib-rs` compression, event hashing, multi-process
task merging, timelining, and Windows Registry (`winreg_default`) traversal
(**up to ~5× faster end-to-end** on event-heavy Windows images) while maintaining
**100% plugin and `.plaso` storage format compatibility**.

#### Installation

Standard Plaso installation works as before (falling back to pure Python if the Rust
extension is not installed). To enable the Rust accelerator:

```bash
# 1. Install Plaso
pip install .

# 2. Install the Rust accelerator (requires Rust toolchain / cargo)
pip install ./rust
# Or, using a prebuilt wheel from GitHub Releases (no Rust compiler needed):
# pip install plaso_rust-*.whl
```

To verify the accelerator is active:

```bash
python3 -c "from plaso.lib import rust_accel; print('Rust accelerator enabled:', rust_accel.IsEnabled())"
```

You can disable the Rust accelerator at any time for A/B comparison:

```bash
PLASO_DISABLE_RUST=1 log2timeline --storage_file out.plaso disk_image.E01
```

#### Testing & Benchmarking

```bash
# Rust unit tests
cargo test --manifest-path rust/Cargo.toml

# Differential parity tests (0-diff Stock Python vs Rust psort output)
pytest tests/rust_parity/test_parity.py

# Reproducible benchmark corpus & A/B runner
python3 benchmarks/build_corpus.py --output-dir /tmp/plaso_corpus
python3 benchmarks/run_benchmarks.py --corpus-dir /tmp/plaso_corpus
```

### Also see

* [Homepage](https://github.com/log2timeline/plaso)
* [Downloads](https://github.com/log2timeline/plaso/releases)
* [Documentation](https://plaso.readthedocs.io)
* [Installation](https://plaso.readthedocs.io/en/latest/sources/user/Users-Guide.html#installing-the-packaged-release)
* Contact information:
  * Plaso channel on [Open Source DFIR Slack community](https://github.com/open-source-dfir/slack)
  * Mailing list for general discussions: [log2timeline-discuss](https://groups.google.com/forum/#%21forum/log2timeline-discuss)
  * Mailing list for development: [log2timeline-dev](https://groups.google.com/forum/#%21forum/log2timeline-dev)
