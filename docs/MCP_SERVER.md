# ARTEX MCP server

ARTEX serves its tasks, findings and reports to MCP clients such as Claude Code and Codex. Clients can read findings with their recorded traffic, change a finding's status, create tasks and start retests.

There are two ways to connect. Both offer the same tools.

| | HTTP endpoint `/mcp` | stdio binary `artex-mcp-server` |
| --- | --- | --- |
| Sign-in | OAuth in the browser; tokens renew themselves | A session token in `ARTEX_TOKEN`, replaced by hand |
| Set-up | Nothing to install | A binary on the client's computer |
| Address | HTTPS or localhost | Any `ARTEX_URL` |

## HTTP endpoint

**System → Settings → MCP access** shows these commands with the address of the server filled in.

```bash
# Claude Code
claude mcp add --transport http artex https://artex.example.com/mcp
claude mcp login artex

# Codex signs in as part of the first command
codex mcp add artex --url https://artex.example.com/mcp
```

The browser opens ARTEX. Sign in if needed, check the name of the client and choose **Allow**.

### The address must be HTTPS or localhost

ARTEX refuses the endpoint and its sign-in over plain HTTP from another computer, because the tokens would cross the network unencrypted. Claude Code refuses that case too. For a server on a private network, choose one of these.

- **HTTPS reverse proxy.** Set up the proxy as in the [README](../README.md#reverse-proxy-deployment-https--exposing-only-443) and set `ARTEX_PUBLIC_URL` to the address users open, for example `https://artex.example.com`. The certificate must be one the client trusts. With a private CA, start Claude Code with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` and Codex with `CODEX_CA_CERTIFICATE=/path/to/ca.pem`.
- **SSH tunnel.** Run `ssh -N -L 8787:127.0.0.1:8787 user@server` on the client's computer and connect to `http://localhost:8787/mcp`. The browser sign-in uses the same tunnel. `ARTEX_PUBLIC_URL` must be empty.

`ARTEX_PUBLIC_URL` holds only a scheme and host, with a port if needed. While it is empty, ARTEX takes the address from each request, and it recognises HTTPS only from a proxy listed in `ARTEX_TRUSTED_PROXIES`. Any proxy in front of ARTEX must then pass the original `Host` header on, because a request for `localhost` counts as local. Once it is set, ARTEX cannot tell a request from the proxy apart from one sent straight to its own port, so keep that port closed to the network.

### Connections

- An access token lasts 1 hour and is renewed with a refresh token. A connection that is not used for 30 days ends.
- **System → Settings → MCP access** lists the connected clients and disconnects them. `claude mcp logout artex` ends the connection from the client.
- Changing or resetting the password, or rotating the secrets, ends every connection.
- Using a refresh token a second time ends the connection it belongs to, except for a retry within 30 seconds.
- ARTEX returns the sign-in only to `localhost`, `127.0.0.1` or `[::1]`, so the client must run on the same computer as the browser. Clients hosted on another server cannot connect.

## stdio binary

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

HTTP redirects are refused so the token cannot leak to another origin.

## Tools

- Read-only: `artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_list_findings`, `artex_get_finding`, `artex_get_finding_traffic`, `artex_list_finding_retests`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`
- Operator actions: `artex_create_task`, `artex_start_finding_retest`, `artex_update_finding_status`

## Security boundaries

- **No approval bypass**: target-gate and command-intercept approvals remain human-only in the ARTEX web UI and are not exposed as MCP tools. A task created with `artex_create_task` has the target gate on and Turbo mode off, so its approval requests wait for a person, or for the model judge if you turned that on under command interception. A retest uses the settings of the finding's task, including Turbo mode if a person turned it on there; once that task is deleted, a retest runs without the target gate. Findings cannot be deleted either.
- **Separate tokens**: an OAuth access token works only on `/mcp`, and a console session token does not work there.
- **Untrusted content**: findings, traffic and reports contain text from the tested targets. Keep the client's own confirmation for commands and edits on.
- **Strict ID validation**: `task_id` and `finding_id` must be positive integers before constructing API paths.
- **Bounded payloads**: a request to `/mcp` is capped at 1 MiB and a tool result at 512 KiB.
