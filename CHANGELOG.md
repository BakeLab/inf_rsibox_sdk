# Changelog

All notable user-facing changes to the RSIBox SDK and CLI are documented here.

## [1.4.0] - Unreleased

*Draft release notes — not yet published.*

### Python SDK

- Lower the minimum Python version from **3.14 to 3.11**.
- Replace CLI subprocess calls with a **direct HTTP client** using only the Python standard library.
- Support explicit API URL, API key, and project configuration while continuing to read credentials and project settings saved by the CLI.
- Add typed interfaces for projects, GPU offers, pricing, hardware, credits, and node management.
- Add `wait_until_running()` and `run()`. The latter returns a `RunResult` containing execution state, exit code, stdout, and stderr.
- Support streaming file uploads and downloads, direct-transfer tickets with fallback where supported, and size/SHA-256 verification.
- Keep Harbor integration optional through `rsibox[harbor]`, requiring Python 3.12+ and Harbor 0.27.0.

### API and SDKs

- Provide the public OpenAPI specification and Go, Python, and TypeScript SDKs with consistent authentication and project resolution.
- Add an optional `region` field to sandbox responses. This exposes region metadata returned by the service; it does not introduce region selection during creation.
- Unify execution terminal-state handling and output collection. Restore the public `ExecState` enum, its `terminal` property, and compatibility imports from `rsibox.wire`. Canonical execution states are `pending`, `done`, `failed`, and `cancelled`; timeouts are failures, not a separate state.
- Fix `rsibox enroll NAME` to print working Linux node bootstrap instructions instead of unsupported `--endpoint` and `--ticket` CLI flags. Run the generated snippet in a root shell on the node; it passes the one-time ticket to curl and the updater through stdin.

### Packaging and Security

- Build release CLI binaries with **Go 1.27.5**, addressing standard-library vulnerabilities in the previous build toolchain.
- Scan the actual CLI binary inside every release wheel before publication. Scan both architecture slices of macOS universal2 binaries.
- Continue providing native CLI wheels for **Linux x86_64/ARM64, macOS universal2, and Windows x64**, including `rsibox` and `rsi`.
- Document that the source distribution contains only the Python SDK. Install a supported platform wheel to obtain the CLI.

### Python API Migration from 1.3.0

**This release includes incompatible Python API changes.**

| Previous API | API in 1.4.0 |
|---|---|
| `client.exec(...)` returns an execution ID | `client.exec_sandbox(...)` returns a response; read `response["exec_id"]` |
| `client.exec_output(...)` | `client.get_exec_output(...)` |
| Manually wait for execution and collect output | Optionally use `client.run(...)`, returning `RunResult` |
| `wait_sandbox(id, state, wait_s)` | Pass the third argument by keyword: `wait_s=...` |
| `put_file(...)` returns `None` | Returns an upload response |

Review these usages before upgrading applications that depend on the Python SDK.

### Release Validation

- All eight standard CI checks passed for the enrollment fix ([run 48802055996](https://github.com/BakeLab/rsibox_sdk/actions/runs/48802055996), commit `fafb9f0`).
- The packaging rehearsal ([run 48785997865](https://github.com/BakeLab/rsibox_sdk/actions/runs/48785997865), commit `cefc5dc`) built all four platform wheels successfully and passed vulnerability scans of their bundled CLI binaries.
- Installation smoke tests passed on Linux x86_64, macOS, and Windows.
- Linux ARM64 was cross-built and scanned; native installation was not tested.
- Windows smoke tests invoked executables by absolute path; PATH lookup was not tested.
- A fresh `publish=false` rehearsal for merged commit `1b240b1`, including the execution-state and enrollment fixes, is pending ([run 48804046411](https://github.com/BakeLab/rsibox_sdk/actions/runs/48804046411)). The preceding installation/scanning results describe the completed packaging rehearsal, not this pending run. **PyPI publication has not occurred.**
