# Using passwd-mcp

The default tool is `deliver_secret`. It writes to a new file on the computer
running the MCP process and returns a receipt. File operations fail closed until
an operator configures a directory and an approval program. To see the active
tools, run `passwd-mcp --list-tools` with the same environment as the host.

| Tool | Enable with | What the agent host sees |
| --- | --- | --- |
| deliver_secret | PASSWD_MCP_WRITE_DIR and PASSWD_MCP_APPROVER | Input link and filename, then saved status and byte count |
| share_file | PASSWD_MCP_READ_DIR and PASSWD_MCP_APPROVER | Local filename and complete output link |
| share_secret | PASSWD_MCP_PLAINTEXT=true | Plaintext input and complete output link |
| retrieve_secret | PASSWD_MCP_PLAINTEXT=true | Complete v3 text link and decrypted text result |

A complete link is sensitive. The host can retain inputs and results. Local
delivery limits what this tool returns. It cannot isolate the file from another
tool running as the same user. Keep plaintext tools disabled unless needed.

## File approval

Configure the following environment in your MCP host. Use separate, private
directories that the agent cannot reconfigure. Use mode 0700 on Unix and an
owner-only ACL on Windows. The output file is created exclusively with mode
0600 on Unix. Each path argument must be a single filename in its configured
directory. The server refuses links for another origin before spending a read.

```json
{
  "PASSWD_SERVER": "https://passwd.page",
  "PASSWD_MCP_WRITE_DIR": "/home/me/private/inbox",
  "PASSWD_MCP_READ_DIR": "/home/me/private/outbox",
  "PASSWD_MCP_APPROVER": "/home/me/bin/confirm-transfer"
}
```

The approval program is an operator-supplied absolute executable. It receives
two arguments, the operation (`deliver_secret` or `share_file`) and the absolute
local path. It must request confirmation through a trusted UI outside MCP
stdio, and exit with status 0 only on approval. Failure, missing configuration
or a one-minute timeout denies the transfer. Keep the executable outside both
directories. No shell command is constructed from the arguments.

Use `deliver_secret` for all files and legacy links. The plaintext tool refuses
legacy links before retrieval because they can contain arbitrary bytes.
Set `raw: true` to preserve ambiguous original legacy JSON. For historical servers opt into `legacy: true` when creating
a share. Older clients can lose file data. Use an updated reader.
If delivery fails after retrieval, the sender may need to issue another link.
