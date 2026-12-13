"""Let AI assistants watch a VFQEC install safely: checks, an MCP server and a local API.

The design keeps the machine in charge and the model in an advisory seat:

* Every tool is read-only and returns metadata: algorithm names, sizes, risks, file
  modes, fingerprints. Key material, plaintext and source lines never leave the machine.
* Tools see configured roots by label (``lab/certs``), never arbitrary paths, and file
  names they return are cleaned and flagged as untrusted, because a scanned file can be
  named to look like an instruction.
* A model can only *propose* a fix. A person approves it with ``vfqec ai approve`` on
  the machine itself, which re-checks the target before changing anything.
* Every call lands in a hash-chained audit log that a post-quantum signature can seal.

Modules: :mod:`.checks` (health), :mod:`.tools` (the tool registry), :mod:`.mcp_server`
(MCP over stdio), :mod:`.httpapi` (MCP over streamable HTTP plus a REST API, token auth),
:mod:`.fixes`, :mod:`.monitor`, :mod:`.notify`, :mod:`.audit`, :mod:`.manifest`.
"""
