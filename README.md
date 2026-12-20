# Upstream Python SDK

Run commands in isolated [Upstream](https://upstream.build) sandboxes. Version `0.1.0a1` is an alpha pre-release. APIs may change.

## Quickstart

From this checkout, use Python 3.10+ and Bash. Enter your API key and organization ID when prompted.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
read -rsp "Upstream API key: " UPSTM_API_KEY
echo
read -rp "Organization ID: " UPSTM_ORG_ID
export UPSTM_API_KEY UPSTM_ORG_ID

.venv/bin/python - <<'PY'
from upstm import Sandbox

with Sandbox.create() as sandbox:
    result = sandbox.exec("echo Hello from Upstream")
    print(result["stdout"], end="")
PY
```

The context manager calls `sandbox.stop()` when the block exits, even if execution or printing fails.

[Apache-2.0](LICENSE)
