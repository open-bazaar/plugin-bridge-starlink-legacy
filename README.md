# Bazaar Compute Legacy Starlink Plugin

Connects a Bazaar Compute Node (`bcn`) to a legacy Bazaar Compute server over HTTP/HTTPS, adapting remote management calls and audit event reports.

## Install

```sh
bcn plugin install open-bazaar/plugin-bridge-starlink-legacy
```

## Configure

Add a `[[starlink]]` entry to your node's `config.toml`:

```toml
[[starlink]]
kind = "starlink-legacy"
server = "https://your-bazaar-server.example.com"
token_env = "STARLINK_TOKEN"
```

| Option   | Description                                                             |
| -------- | ----------------------------------------------------------------------- |
| `server` | Base URL of the Bazaar Compute server.                                  |
| `token`  | Computer token issued by the server (or set `token_env` to an env var). |

Run `bcn plugin show starlink-legacy` to inspect all options and required permissions.
