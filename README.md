# MeshSpamTracker

Receive-only firmware that helps MeshCore communities find the source of spam and bot messages.

Website, browser installer and guide: **https://meshspamtracker.org**

- Runs on the Heltec WiFi LoRa 32 V3 and on the Heltec T114 with GPS.
- Only listens. It never transmits on LoRa, does not join the mesh and does not relay.
- You describe what to track: radio preset, channel hashes, message lengths, bot names, keywords.
- Shows signal strength, tells direct from relayed messages, logs everything, and exports KML and GPX maps.

## Intended use

This tool exists to locate spam, flooding and bot traffic that damages a shared mesh. It is not for finding repeaters, following ordinary users or settling personal disputes. There is no way to pick a node and follow it, and signal strength and position are recorded only for messages that match the tracking rules.

## This repository

| Folder | Content |
| --- | --- |
| `index.html`, `guide.html`, `style.css` | The website |
| `t114/` | Setup, download and live-map page for the T114 (Web Serial and Web Bluetooth) |
| `firmware/` | Ready-to-flash files |
| `install/` | ESP Web Tools 10.5.2 (Apache-2.0), used by the browser installer for the Heltec V3 |
| `source/` | Firmware source code |

## Status

Early release. The Heltec V3 version has the most field use. On the T114, Bluetooth and the live map are new. Please report problems in the issue tracker.

Not affiliated with the MeshCore project or with Heltec.
