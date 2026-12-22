# Workspace SSH helper

This directory builds a small wrapper around Coder's `agent/agentssh` server from `github.com/coder/coder/v2` **v2.40.3**. It does not include or contact the Coder control plane.

The helper listens only on `127.0.0.1:2222`. Coder's server uses `NoClientAuth` because its normal trust boundary is the authenticated control-plane dial. LibreDev preserves that boundary: the server authorizes the user before bridging the WebSocket byte stream to this loopback listener. Do not expose this helper directly on a pod or host interface.

The wrapper adds graceful signal handling, a fresh host signer, and a configurable working directory (`LIBREDEV_SSH_FOLDER`, default `/home/coder/workspace`). PTYs, SFTP, and forwarding stay implemented by Coder's audited server rather than by a second SSH stack.

## Build

Use Go **1.26.12** exactly. Newer Go toolchains can fail in Coder's pinned Tailscale dependency with `invalid reference to runtime.nanotime1`.

```sh
GOTOOLCHAIN=go1.26.12 go build -trimpath -ldflags='-s -w' -o libredev-workspace-ssh .
```

The resulting binary uses the workspace image's glibc. `go.mod` records Coder's required fork replacements and `go.sum` pins the dependency graph. Coder's AGPL license is preserved in `LICENSE.coder`; LibreDev is distributed under the same license family.
