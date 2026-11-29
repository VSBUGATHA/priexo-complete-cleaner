# Building Priexo Complete Cleaner (Windows)

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Rust | stable (edition 2024) | `rustup default stable` |
| Node.js | 20+ / 24 LTS | builds the React + TypeScript UI |
| Windows | Visual Studio 2022 Build Tools ("Desktop development with C++") + Windows 10/11 SDK | WebView2 Runtime is built into Windows 10/11 |

## Setup & Development

```bash
git clone https://github.com/VSBUGATHA/priexo-complete-cleaner
cd priexo-complete-cleaner
npm ci
npm run tauri:dev
```

For UI-only preview without compiling Rust:

```bash
npm run dev
```

## Checks & Tests

```bash
npm run typecheck
npm test
cargo check --manifest-path src-tauri/Cargo.toml
```

## Release Build

```bash
npm run tauri:build
```

Outputs NSIS installer under `src-tauri/target/release/bundle/nsis/Priexo Cleaner_1.0.0_x64-setup.exe`.
