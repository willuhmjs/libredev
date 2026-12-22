# libredev

Self-hosted development environments with a Rust control plane, SvelteKit UI, and Terraform/OpenTofu workspaces.

## Build and test

```sh
cargo build --workspace --locked
cargo test --workspace --locked
pnpm --dir site install --frozen-lockfile
pnpm --dir site build
```

## Container

```sh
docker pull ghcr.io/willuhmjs/libredev:latest
```

Licensed under AGPL-3.0-only.
