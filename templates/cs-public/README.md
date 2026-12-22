# CS Public Node workspace

A minimal in-cluster workspace with Node.js, npm, a persistent Longhorn workspace volume, and one LibreDev agent. It does not include the optional web servers, databases, Jupyter, or other installers from Coder's modular template.

## Editor and terminal access

- **VS Code Web** opens the declared `code-server` app on port 8080.
- **Web terminal** opens the agent PTY through the existing workspace terminal page.
- **SSH** runs `libredev ssh <workspace>` or `ssh libredev-<workspace>` after `libredev config-ssh`.
- **VS Code Desktop** uses VS Code Remote SSH. After authenticating the CLI, run `libredev config-ssh` once on your workstation, then select the desktop button or run `libredev workspace open <workspace> --editor vscode`.

## Publish and create

```sh
libredev templates push cs-public templates/cs-public
libredev workspace create node-dev --template cs-public
```
