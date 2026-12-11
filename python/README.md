# rsibox

Official CLI (`rsibox` / `rsi`) and zero-dependency Python 3.11+ SDK for [RSIBox](https://rsibox.ai) cloud GPU sandboxes.

## Install

```bash
pip install rsibox
# or install as a standalone CLI tool with uv:
uv tool install rsibox
```

Platform wheels include the native CLI. The source distribution (sdist) contains
only the Python SDK; installing it does not install `rsibox` or `rsi` commands.
Use a supported platform wheel when you need the CLI.

Optional Harbor adapter (Python 3.12+):

```bash
pip install "rsibox[harbor]"
```

## CLI Quickstart

```bash
rsibox login                 # Sign in via browser (OAuth Device Flow) or verify RSIBOX_API_KEY
rsibox doctor                # Verify configuration, auth, API health, and project
rsibox project list          # List accessible projects
rsibox project offers        # Inspect available GPU models and limits

rsibox box create --accelerator rtx5080:1 --cores 4 --memory 16GiB --disk 50GiB
rsibox box ls
rsibox box exec <BOX_ID> -- nvidia-smi
```

`rsi` is installed alongside `rsibox` as a short alias (`rsi --version`, `rsi box ls`).

## Python SDK Quickstart

```python
from rsibox import RsiboxClient

with RsiboxClient() as client:
    box = client.create_sandbox({"network": "none", "life": "15m"})
    try:
        client.wait_until_running(box["id"])
        res = client.run(box["id"], ["uname", "-a"])
        print(res.stdout)
    finally:
        client.stop_sandbox(box["id"])
```

## Authentication & Project Resolution

Both the CLI and SDK resolve credentials in the same order:

1. **Gateway origin**: explicit option → `RSIBOX_API_URL` → `https://rsibox.ai`
2. **Bearer token**: explicit option → `RSIBOX_API_KEY` → `~/.config/rsibox/session-<sha256(origin)>.json`
3. **Project slug**: explicit option / `--project` → `RSIBOX_PROJECT` → `~/.config/rsibox/project-<sha256(scope)>.json`
