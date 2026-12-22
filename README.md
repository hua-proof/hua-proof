**English** · [Français](README.fr.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="library/assets/logo/hua-proof-logo-dark.svg">
    <img src="library/assets/logo/hua-proof-logo.svg" alt="HUA Proof" width="340">
  </picture>
</p>

# HUA Proof — verifiable identity library

A library for **any system that must know who it is talking to**: a control centre and a machine, a server and a phone, an application and a sensor. Each side keeps its own key, preferably inside a physical object, and checks every message against the configuration it holds itself. It is a library, not a service: nothing to start, no account, no central server.

**See it at work, in one minute.** The installation, a verified command, then four attempts to cheat; every answer on screen is the library's own.

https://github.com/user-attachments/assets/c786e4da-63ad-4682-becd-4bb2ee5fbf8e

Created by Richard Kaboré, licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Where to start

| You want to | Go to |
| --- | --- |
| Install the library in a JavaScript or TypeScript project | [library/README.md](library/README.md), section "Install in your project" |
| Use it from Python, Java, C#, Go or Rust | The guide of your language: [Python](ports/python/README.md), [Java](ports/java/README.md), [C#](ports/csharp/README.md), [Go](ports/go/README.md), [Rust](ports/rust/README.md) |
| Use it from any other language | [library/BRIDGE.md](library/BRIDGE.md) |
| Use the library through an AI agent or a coding assistant | [library/AGENTS.md](library/AGENTS.md) |
| Find what a function does | [library/API.md](library/API.md) |
| Know what is guaranteed and what is not | [library/SECURITY.md](library/SECURITY.md) |
| Report a security problem | [SECURITY.md](SECURITY.md) |
| Propose a change | [CONTRIBUTING.md](CONTRIBUTING.md), and the [code of conduct](CODE_OF_CONDUCT.md) |
| See what changed between versions | [library/CHANGELOG.md](library/CHANGELOG.md) |

## What this repository contains

| Folder | Content |
| --- | --- |
| `library` | The complete reference in JavaScript and TypeScript, its documents, its examples, its tests and the universal bridge. This is the folder that becomes the package `hua-proof`. |
| `ports` | The native trust core in Python, Java, C#, Go and Rust, the contract they share ([ports/CONTRACT.md](ports/CONTRACT.md)) and a Python client for the bridge. |

The notices of the third-party files are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## State of this version

This is a release candidate. The exact results of its verification are in [library/verification-results.md](library/verification-results.md), and what is not proven yet is listed at the end of [library/README.md](library/README.md).
