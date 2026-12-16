<div align="center">

# GSC-MCP

*Find the queries that bring people to your site, inspect indexed pages, and manage sitemaps from your MCP client.*

![Read tools](https://img.shields.io/badge/Read_tools-6-8ad7eb?style=for-the-badge&logo=git&logoColor=D9E0EE&labelColor=1E202B&color=8ad7eb)
![Write tools](https://img.shields.io/badge/Write_tools-4-86dbc0?style=for-the-badge&logo=git&logoColor=D9E0EE&labelColor=1E202B&color=86dbc0)

**Built with**

![Go](https://img.shields.io/badge/Go-1E202B?style=for-the-badge&logo=go&logoColor=00ADD8)
![Google Search Console](https://img.shields.io/badge/Google_Search_Console-1E202B?style=for-the-badge&logo=googlesearchconsole&logoColor=458CF5)

[Get started](#getting-started) · [Usage](#usage) · [All 10 tools](#tool-reference) · [Authentication](#authentication) · [Troubleshooting](#troubleshooting)

</div>

## Overview

GSC-MCP connects Codex and other Model Context Protocol clients to all ten methods in the [Google Search Console API](https://developers.google.com/webmaster-tools/v1/api_reference_index). Developers and SEO teams can investigate traffic changes and manage properties from the same conversation. Your client launches the Go binary locally and communicates over standard input and output (stdio).

## Features

- **Search performance** — Compare clicks, impressions, click-through rate and average position by query, page, country or device.
- **URL inspection** — Check Google's indexed version of a page, including coverage, canonical URLs and rich results.
- **Sitemap management** — Expand sitemap indexes, investigate processing errors and resubmit corrected sitemaps.
- **Property access** — See which properties your account can access and the permission level for each one.
- **Browser sign-in** — Approve access on the first tool call and reuse it across sessions with automatic token refresh.

## Connect ChatGPT

In ChatGPT's app settings, create an app with the following values.

| Field | Value |
| --- | --- |
| Name | GSC MCP |
| Description | Analyze search performance, inspect indexed URLs and manage properties and sitemaps. |
| MCP server URL | `https://gsc.razeev.com/mcp` |
| Authentication | OAuth |

Use Client ID Metadata Documents (CIMD) and leave manual OAuth credentials blank. Approve access directly in Google, then ask ChatGPT to call `list_sites`. The app has read and write access to your Search Console properties.

The server publishes OAuth protected resource and authorization server metadata. The server validates ChatGPT’s HTTPS client metadata and exact callback URL. Browser OAuth supports ChatGPT and Codex CIMD. Dynamic registration is disabled. Recreate legacy connections using CIMD. Google handles consent directly. The server validates S256 PKCE and exchanges the Google authorization code when ChatGPT redeems its code. Access tokens last one hour. Refresh tokens last 30 days and renew on use. For a self-hosted instance, register your own server’s `/oauth/callback` URL in Google Cloud. ChatGPT redirects are handled by the server.

## Connect Codex over HTTP

Use a recent Codex CLI with CIMD support. Codex opens your browser, receives the Google sign-in result on a temporary loopback port and saves the credentials. No manual token setup is required.

**Local server** — Enable the Search Console API and register `http://localhost:3000/oauth/callback` on your Google **Web application** OAuth client. Put its lowercase `client_id` and `client_secret` in the private `.env` beside the executable.

```sh
go build -o gsc-mcp .
GSC_HTTP=1 ./gsc-mcp
```

With the server running, register it once in another terminal.

```sh
codex mcp add gsc --url http://localhost:3000/mcp --oauth-client-registration cimd
```

The local server binds to loopback. Keep the generated `.env.local.key` private and stable across restarts. If you delete it, sign in again with `codex mcp login gsc --oauth-client-registration cimd`. Run `codex mcp list` to verify the OAuth connection.

**Hosted server** — For deployments running this version, use the hosted URL instead.

```sh
codex mcp add gsc --url https://gsc.razeev.com/mcp --oauth-client-registration cimd
```

### Deploy your own instance

1. Enable the Google Search Console API and create a **Web application** OAuth client. Register the exact authorized redirect URI `https://YOUR-DOMAIN/oauth/callback`. Use a separate Desktop client for local stdio.
2. Set Vercel production variables `client_id`, `client_secret` and `GSC_TOKEN_KEY`. Generate a unique encryption key with `openssl rand -hex 32` and store it as a sensitive variable. Set `GSC_HOST` to your canonical hostname without a scheme if overriding `VERCEL_PROJECT_PRODUCTION_URL`. For additional production domains, set `GSC_HOST_ALIASES` to a comma-separated list of hostnames and register each domain’s `/oauth/callback` with Google.
3. Deploy and connect your MCP client to `/mcp` using OAuth. Google consent grants read and write access to that user's properties. Any Google account allowed by your consent configuration can sign in to its own account.

Hosted tokens contain an encrypted Google refresh token. Treat them like passwords. The server stores no per-user files or database records. Revoke the app in Google account settings to stop access to Google data. Rotating `GSC_TOKEN_KEY` invalidates all issued bearer tokens. The hosted server requires a valid token even for tool discovery.

## Getting started

You'll need Go 1.26 or later, a stdio MCP client and a Google account with access to a Search Console property. For a machine without a browser, see [Authentication](#authentication).

### 1. Build the server

**Clone the repository** if you don't already have a local copy.

```sh
git clone https://github.com/razeevascx/gsc-mcp.git
```

**Enter the project directory.**

```sh
cd gsc-mcp
```

**Build the binary and print its absolute path.** Save the printed path for step 3.

```sh
go build -o gsc-mcp .
printf '%s/gsc-mcp\n' "$PWD"
```

### 2. Configure Google OAuth

1. Enable the [Google Search Console API](https://console.cloud.google.com/apis/library/searchconsole.googleapis.com) in your Google Cloud project.
2. Configure branding and audience in Google Auth Platform. If your external app is in testing, add your Google account as a test user.
3. Configure the read and write scope `https://www.googleapis.com/auth/webmasters`. Create a **Desktop app** client in [Google Auth Platform → Clients](https://console.cloud.google.com/auth/clients).

**Save the two client values** in a file named `.env` beside the binary. Use the lowercase keys shown here.

```dotenv
client_id=YOUR_GOOGLE_CLIENT_ID
client_secret=YOUR_GOOGLE_CLIENT_SECRET
```

**Restrict access on macOS or Linux.** Git ignores this file. Keep its contents private.

```sh
chmod 600 .env
```

### 3. Connect your MCP client

**For Codex**, add this entry to `~/.codex/config.toml`. Replace the command with the absolute path from step 1.

```toml
[mcp_servers.gsc]
command = "/absolute/path/to/gsc-mcp"
tool_timeout_sec = 200
```

**For clients using `mcpServers`**, add the equivalent JSON entry and replace the path.

```json
{
  "mcpServers": {
    "gsc": {
      "command": "/absolute/path/to/gsc-mcp"
    }
  }
}
```

### 4. Verify access

**Restart the MCP client** and send this prompt.

```text
Call list_sites and show each Search Console property with my permission level.
```

The first API call opens Google sign-in on the machine running the server. Choose your account and approve access. The server waits up to three minutes for the browser to return to a temporary port on `127.0.0.1`. Once authorized, `list_sites` returns the properties visible to that account.

## Usage

Copy the exact `siteUrl` from `list_sites`. A domain property looks like `sc-domain:example.com`. A URL-prefix property can look like `https://example.com/`, including the trailing slash.

### Find top mobile queries

> For sc-domain:example.com, show the 50 mobile queries with the most clicks in January 2026. Include impressions, CTR and average position.

The corresponding `query_search_analytics` arguments are shown below. Replace the example property with your own.

```json
{
  "siteUrl": "sc-domain:example.com",
  "startDate": "2026-01-01",
  "endDate": "2026-01-31",
  "dimensions": ["query"],
  "filters": [
    {"dimension": "device", "operator": "equals", "expression": "MOBILE"}
  ],
  "rowLimit": 50,
  "startRow": 0
}
```

Dates include both endpoints in Pacific time. All filters must match. Omit `dimensions` for totals. When grouping by multiple dimensions, read each row's keys in the order you requested.

The server defaults to 100 rows. To fetch the next page in this example, set `startRow` to 50. Google limits requests to 25,000 rows and may return only the top results. See [Search Analytics](https://developers.google.com/webmaster-tools/v1/searchanalytics/query) for supported combinations of `type`, `dataState`, `aggregationType` and dimensions.

## Tool reference

### Read tools

| Tool | Inputs | What you get |
| --- | --- | --- |
| `list_sites` | None | Accessible properties and permissions |
| `get_site` | `siteUrl` | Permission level for one property |
| `query_search_analytics` | `siteUrl`, `startDate`, `endDate` | Performance metrics with optional grouping and filters |
| `inspect_url` | `siteUrl`, `inspectionUrl`, optional `languageCode` | Google's indexed snapshot of the page. Live testing is unavailable. |
| `list_sitemaps` | `siteUrl`, optional `sitemapIndex` | Submitted sitemaps or children of an index |
| `get_sitemap` | `siteUrl`, `sitemapUrl` | Processing status, errors and content counts |

### Write tools

**These calls change your Search Console account.** Both delete tools are marked destructive. Configure approvals in your MCP client if you want to review changes before execution.

| Tool | Inputs | Effect |
| --- | --- | --- |
| `add_site` | `siteUrl` | Add a property to the account. Ownership verification is separate. |
| `delete_site` | `siteUrl` | Remove a property from the current account. |
| `submit_sitemap` | `siteUrl`, `sitemapUrl` | Submit or resubmit a sitemap. |
| `delete_sitemap` | `siteUrl`, `sitemapUrl` | Remove the submission. The hosted file remains. |

Use absolute URLs for `inspectionUrl`, `sitemapUrl` and `sitemapIndex`. Successful writes return `{"ok": true}`.

## Authentication

The server checks credentials in the following order. Set path variables in the MCP client's environment. The server reads only `client_id` and `client_secret` from the dotenv file.

| Priority | Source | When to use it |
| --- | --- | --- |
| 1 | `GSC_OAUTH_CLIENT_FILE` | Point directly to a downloaded Desktop OAuth client JSON file. |
| 2 | `GOOGLE_APPLICATION_CREDENTIALS` | Supply a service account or other Google credentials file. |
| 3 | `GSC_ENV_FILE` or `.env` beside the binary | Use browser sign-in. Set an absolute file path for `go run .` or a custom location. |
| 4 | [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) | Use credentials available in the environment when no file is configured or found. |

For a service account, grant its email access under **Search Console → Settings → Users and permissions**. The OAuth scope alone cannot grant access to a property.

### Token storage and account changes

Browser sign-in keeps access tokens in memory and stores one plaintext refresh token per OAuth client ID. On Unix, only the file owner can read or write it.

| Platform | Refresh token directory |
| --- | --- |
| macOS | `~/Library/Application Support/gsc-mcp/` |
| Linux | `$XDG_CONFIG_HOME/gsc-mcp/` or `~/.config/gsc-mcp/` |
| Windows | `%AppData%\gsc-mcp\` |

To switch accounts, stop the server, remove the corresponding `.refresh` file, restart and call `list_sites`. To revoke access, remove the app from your Google account's connected apps.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Tools appear but sign-in never opens | Call `list_sites` to trigger authentication. Check credential priority and restart after editing `.env`. |
| Sign-in times out | Allow up to three minutes in the client. Complete consent in a browser on the server machine, then retry the tool. |
| Google returns HTTP 403 | Check the API is enabled and the account has permission for that exact property. Read-only user credentials need fresh consent for writes. |
| A property is missing | Check the signed-in account and compare the domain and URL-prefix entries from `list_sites`. |

## Development

Run the tests and static checks from the repository root.

```sh
go test ./...
go vet ./...
```

Tests use an in-memory MCP client and mocked Google responses. OAuth tests need permission to bind a temporary localhost port. They run without Google credentials.
