# limen-crowdstrike-notify

A [Limen](https://github.com/CRC-BARRACUDA/Limen) module that shows a **popup or
desktop notification on CrowdStrike fleet hosts**. It depends on the
[`crowdstrike`](https://github.com/CRC-BARRACUDA/limen-crowdstrike) module for
authentication and the live host inventory, then runs an **OS-appropriate script
over Falcon Real Time Response (RTR)** on the chosen hosts.

## How it works

1. **Fetch hosts** — pulls the inventory from the `crowdstrike` capability.
2. Type a **message** and choose **Popup dialog** or **Desktop notification**.
3. **Send** to one host (right-click a row) or **all listed** hosts.

Hosts are grouped by OS and one RTR batch runs per OS, each with the right script:

| OS | Script |
|----|--------|
| Windows | `msg *` — reaches every interactive session (RTR runs as SYSTEM) |
| macOS | `osascript` run as the logged-in console user |
| Linux | `wall` — broadcasts to all terminals (RTR runs as root) |

## Provides / requires

- Provides: `crowdstrike.notify`
- Requires: `crowdstrike >= 0.1` (installed automatically as a dependency)
- Permissions: reaches `*.crowdstrike.com`; **executes on fleet hosts** — the
  `send_all` / `send_one` methods prompt for consent; RTR `runscript` is an
  admin-tier command in Falcon.

## Notes

The per-OS scripts are sensible starting points — showing UI on a remote machine
depends on session/desktop context, so tune them for your environment. Requires
a Falcon tenant with **RTR enabled** and the `crowdstrike` module configured.
Licensed GPL-3.0-or-later.
