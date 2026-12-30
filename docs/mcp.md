# Using passwd-mcp

The default tool is `deliver_secret`. It writes to a new file on the computer
running the MCP process and returns the saved status and byte count.
File operations fail closed until an operator configures a directory and an
approval program. To see the active tools, run `passwd-mcp --list-tools` with the same environment as the host.

| Tool | Enable with | What the agent host sees |
| --- | --- | --- |
| deliver_secret | PASSWD_MCP_WRITE_DIR and PASSWD_MCP_APPROVER | Input link and filename, then saved status and byte count |
| share_file | PASSWD_MCP_READ_DIR and PASSWD_MCP_APPROVER | Local filename and complete output link |
| share_secret | PASSWD_MCP_PLAINTEXT=true | Plaintext input and complete output link |
| revoke_secret | PASSWD_MCP_RECEIPT_DIR and PASSWD_MCP_APPROVER | Receipt filename and cancellation status |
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
two arguments, the operation (`deliver_secret`, `share_file`, `save_receipt` or
`revoke_secret`) and the absolute local path. It must request confirmation
through a trusted UI outside MCP stdio and exit with status 0 only on approval.
Failure, missing configuration or a one-minute timeout denies the transfer.
The process checks all configured directories for each transfer and rejects
an executable inside any of them. It passes arguments directly to the helper
without constructing a shell command.

Use `deliver_secret` for all files and legacy links. The plaintext tool refuses
legacy links before retrieval because they can contain arbitrary bytes.
Set `raw: true` to preserve ambiguous original legacy JSON.
For historical servers opt into `legacy: true` when creating
a share. Older clients can lose file data. Use an updated reader.
If delivery fails after retrieval, the sender may need to issue another link.

## Optional cancellation receipts

Set `PASSWD_MCP_RECEIPT_DIR` to a dedicated absolute directory, for example
`/home/me/private/receipts`. Use a private directory outside the input and
output trees. Neither tree may sit inside the receipt directory. Use real
directories with mode 0700 on Unix or owner-only ACLs on Windows. The process
checks Unix directory permissions and relies on the operator for Windows ACLs.
Symlinked directories, symlinked files and files with multiple hard links are
refused. Use a trusted parent directory and keep other tools away from receipts.

With this option enabled, add `"receipt": "sample.json"` to a `share_file`
or `share_secret` call. Saving requires a separate `save_receipt` approval
and a new filename. Denial or a reservation failure stops the upload. A
successful result includes the recipient link and `receipt_saved: true`.
If the server omits the token or sends an unusable one, the tool returns
the link, `receipt_saved: false` and a warning. The same applies if saving
the receipt fails after upload. The tool never retries with an older format.
Legacy creation cannot request a receipt.

To stop future retrievals, call `revoke_secret` with
`{"receipt":"sample.json"}`. The helper must approve `revoke_secret`.
The receipt must match `PASSWD_SERVER`. On success the tool returns
`{"revoked":true}`. Existing copies and responses already in flight may
still be available. The tool leaves the receipt on disk.

Anyone with a receipt can cancel its share. It contains no decryption key.
Keep the file local and never paste its contents into a chat or tool call.
The MCP response never includes the cancellation token.
