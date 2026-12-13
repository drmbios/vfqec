# Connecting AI assistants to a VFQEC install

`vfqec ai` gives a model a small, read-only window into one machine running VFQEC:
is the post-quantum code still correct, are key files protected, have pinned
dependencies drifted or gained advisories, did installed files change, and where
does classical crypto still live. The model can explain what it sees and queue a fix;
a person approves it at the terminal.

## 1. Choose what the tools may read

```bash
vfqec ai init --root lab=~/vfqec-lab --root repo=~/src/my-project
vfqec ai check            # the same report a model will get
```

Roots are referred to by label (`lab`, `lab/keys`). Paths outside a root, `..`, and
symlinks that leave a root are refused. Optional settings:

```bash
vfqec ai init --allow-network yes                    # OSV advisory lookups for pinned packages
vfqec ai init --webhook https://hooks.example.org/x  # alerts from `vfqec ai watch`
export VFQEC_AI_WEBHOOK_SECRET=...                   # sign webhooks (X-VFQEC-Signature)
```

## 2. Connect a client

**Local (stdio)**, for Claude Desktop, Claude Code, IDE assistants or a local model
runner that speaks MCP. `vfqec ai client-config` prints:

```json
{"mcpServers": {"vfqec": {"command": "vfqec-ai", "args": ["mcp"]}}}
```

Add `"--read-only"` to `args` to hide the proposal tool. With Claude Code:
`claude mcp add vfqec -- vfqec-ai mcp`. See [`mcp-stdio.json`](mcp-stdio.json).

**Over HTTP**, for an agent in a container, another machine on a lab network, or a
cloud model through a tunnel you control:

```bash
vfqec ai token                    # read-only; add --allow-proposals for the propose scope
export VFQEC_AI_TOKEN=vfqec_...   # printed once; only its hash is stored
vfqec ai serve --port 8765        # http://127.0.0.1:8765/mcp
```

See [`mcp-http.json`](mcp-http.json). The same tools are plain REST:

```bash
curl -s -H "Authorization: Bearer $VFQEC_AI_TOKEN" http://127.0.0.1:8765/v1/tools
curl -s -X POST -H "Authorization: Bearer $VFQEC_AI_TOKEN" \
  -d '{"root": "lab", "min_risk": "high"}' http://127.0.0.1:8765/v1/tools/vfqec_scan_crypto
```

To serve beyond loopback, add the host with `vfqec ai init --allowed-host lab-01.internal`
and run `vfqec ai serve --host 0.0.0.0 --allow-remote --tls-cert cert.pem --tls-key key.pem`.

## 3. Tools

| Tool | What it returns |
|---|---|
| `vfqec_status` | version, roots, settings, last report time |
| `vfqec_run_checks` | every check below in one report |
| `vfqec_self_test` | known-answer tests for SHA3, ML-KEM-768/1024, ML-DSA-65, X-Wing, plus round trips |
| `vfqec_scan_crypto` | crypto inventory of a root: family, risk, file and line, never the line's text |
| `vfqec_check_keys` | key files whose mode lets other users read them, or owned by another user |
| `vfqec_check_dependencies` | installed versions against the pins, and OSV advisories if enabled |
| `vfqec_verify_integrity` | installed files against the signed manifest |
| `vfqec_recent_events` | the latest notifications from `vfqec ai watch` |
| `vfqec_suggest_fixes` | rule-based fixes for the last report |
| `vfqec_list_proposals` | queued, approved and rejected proposals |
| `vfqec_propose_fix` | queue `restrict_key_permissions`, a `patch` or `advice` (propose scope only) |

## 4. Fixes stay with people

```bash
vfqec ai proposals
vfqec ai show 3f2a9c1b0d4e      # includes the full patch, terminal escapes removed
vfqec ai approve 3f2a9c1b0d4e   # asks for confirmation; refuses to run without a terminal
```

`--yes` skips the confirmation and the terminal check, so anything that can run
commands as you (including an assistant with shell access) can approve with it.
Give assistants the MCP or HTTP tools, not a shell, if approval must stay with you.

Approving `restrict_key_permissions` sets mode 600 only if the file is still the one
proposed and not a symlink. Approving a patch marks it approved and prints the
`git apply` command for you to review and run.

## 5. Monitoring

```bash
vfqec ai watch --interval 3600          # or --once from cron or a systemd timer
```

The first run reports anything at warn or fail; later runs report only changes, such
as a check getting worse or a new high-risk finding. Events go to
`~/.vfqec-ai/notifications.jsonl` and, if set, the webhook.

## 6. Proof of what happened

```bash
vfqec ai manifest create --key release.sk   # sign the installed package files (ML-DSA/SLH-DSA)
vfqec ai manifest verify --key release.vk   # keep the .vk somewhere the model can't write
vfqec ai audit --verify                     # every tool call, hash-chained
vfqec ai audit --seal audit.sk              # sign the current head
```

## 7. Asking a model directly

`vfqec ai ask` sends the latest report to the provider in `LLM_PROVIDER` (`openai`,
`anthropic` or any OpenAI-compatible endpoint, including local ones through
`LLM_BASE_URL`) and prints its triage. It sends statuses and counts only; add
`--include-paths` to include file paths. For example `LLM_PROVIDER=anthropic
LLM_MODEL=claude-opus-5-5`, or a local server with `LLM_PROVIDER=openai
LLM_BASE_URL=http://127.0.0.1:11434/v1` (set `LLM_API_KEY` to any value if the
local server doesn't check keys).
