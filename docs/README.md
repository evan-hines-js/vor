# Vor's docs

Hello! Pick a door. The guides under **Start here** are for anyone who
keeps passwords in Vor. The rest are where the real machinery lives, for
the curious (she'd approve).

## Start here

| Page | What's inside |
|---|---|
| [Where things stand](STATUS.md) | Using Vor for personal secrets and when the stakes are too high. |
| [How Vor works](HOW_IT_WORKS.md) | Vaults, invitations, sync and files. |
| [Demo Vor on one Mac](LOCAL_DEMO.md) | Launch Alice, Bob and Carol, share a login, and watch an edit sync back. |
| [What Vor hides, and from whom](PRIVACY.md) | Who can see what. |
| [Sharing carefully](SHARING_CAREFULLY.md) | A checklist for when it really matters. |

## The deep end

| Page | What's inside |
|---|---|
| [Architecture](ARCHITECTURE.md) | The pieces, and how each everyday action flows through them. |
| [Vault design](DESIGN.md) | The rules the engine follows: entries, conflicts, membership, sync, files, disk. |
| [Security](SECURITY.md) | Protections, attacks and remaining risks. |
| [Threat model](THREAT_MODEL.md) | Who Vor defends against. |
| [Onion addresses](ONION_ADDRESSES.md) | How each device's address is made and when it moves. |
| [Command API](APP_API.md) | Every command scripts and the app use. |
| [Testing](SIMULATION.md) | Simulators, fuzzing, desktop scenarios and the eight-client chaos run. |
| [Supply chain](SUPPLY_CHAIN.md) | Dependency checks, reproducible builds and release signing. |

## Helping out

- [Contributing](../CONTRIBUTING.md): how the code is kept, and the test commands.
- [Reporting a security problem](../SECURITY.md) and the
  [code of conduct](../CODE_OF_CONDUCT.md).
- [Patched dependencies](../vendor/README.md): each vendored package, its
  baseline and its patches. Every patch set keeps its own notes in
  `patches/<crate>/README.md`.
