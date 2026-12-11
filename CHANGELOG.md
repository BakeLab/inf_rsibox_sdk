# Changelog

All notable user-facing changes to the RSIBox SDK and CLI are documented here.

## [1.4.0] - 2026-12-10

### Added
- **Python 3.11–3.14 support**: Lowered `requires-python` from `>=3.14` to `>=3.11` with a zero-dependency pure-HTTP Python SDK (`rsibox[harbor]` available as an optional extra).
- **Direct file transfers**: `upload` and `download` now support direct high-throughput file transfers with automatic fallback.
- **Multi-region sandboxes**: Added `region` selection and metadata when creating and inspecting sandboxes.
- **Prebuilt cross-platform CLI wheels**: `pip install rsibox` bundles native `rsibox` and `rsi` binaries for Linux (`x86_64`, `aarch64`), macOS (`universal2`), and Windows (`amd64`).

### Fixed
- Restored the public Python `ExecState` enum, its `terminal` property, and imports from `rsibox.wire`. Define execution states in OpenAPI as `pending`, `done`, `failed`, and `cancelled`; align SDK helpers and CLI handling with this contract. Timeouts are failures, not a separate execution state.
- Unified command execution terminal-state handling across SDK clients and CLI commands.
