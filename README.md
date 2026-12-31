# MeshSpamTracker

Receive-only firmware that helps MeshCore communities find the source of spam and bot messages.

Website, browser installer and guide: **https://meshspamtracker.org**

- Runs on the Heltec WiFi LoRa 32 V3 and V4, the Heltec T114 with GPS and the Seeed Wio Tracker L1 / L1 Pro.
- Only listens. It never transmits on LoRa, does not join the mesh and does not relay.
- You describe what to track: radio preset, channel hashes, message lengths, bot names, keywords.
- Finds a flood of messages by itself and offers to track it.
- Shows signal strength, tells direct from relayed messages, logs everything, and exports KML and GPX maps.
- The board's screen can speak English, Portuguese, Spanish, French, German, Italian or Polish.
- Recognises the sender's own radio by its small frequency error, says which of two places is stronger, and ranks the directions of a directional antenna.

## Intended use

Report findings only to your national radio regulator, or to the police if you believe a crime is involved. Do not publish or share a suspected person's name, address or location, and do not confront anyone. Results are an estimate, not proof.

This tool exists to locate spam, flooding and bot traffic that damages a shared mesh. It is not for finding repeaters, following ordinary users or settling personal disputes. There is no way to pick a node and follow it, and signal strength and position are recorded only for messages that match the tracking rules.

## This repository

| Folder | Content |
| --- | --- |
| `index.html`, `guide.html`, `method.html`, `find-a-sender.html`, `changelog.html`, `privacy.html`, `style.css` | The website |
| `map/`, `screens/` | Map of downloaded logs, and what the screens mean |
| `t114/`, `l1/` | Setup, download and live-map pages for the T114 and the Wio Tracker L1 (Web Serial and Web Bluetooth) |
| `v3/`, `v4/` | Pages of the Heltec V3 and V4 over Web Bluetooth |
| `flash/` | Installs the T114 firmware from the browser |
| `firmware/` | Ready-to-flash files |
| `install/` | ESP Web Tools 10.5.2 (Apache-2.0), used by the browser installer for the Heltec V3 and V4 |
| `source/` | Firmware source code |

## Status

MeshSpamTracker runs on real boards and tracks real spam on a live network. All four boards have many hours of field drives behind them: the Heltec V3, the Heltec V4, the Heltec T114 and the Seeed Wio Tracker L1. Receiving, GPS, stops, Bluetooth, the live map, the downloads and the map page are all confirmed on real hardware. Field tests are going on with great results.

One board is enough to start. New versions come from what we learn in the field, and the focus now is the last step: getting even closer to a sender. Tried it? Tell us how it went in the [issue tracker](https://github.com/mstpg4k/meshspamtracker/issues).

## Licence

MIT, see `LICENSE`. Third-party parts keep their own licences: ESP Web Tools in `install/` (Apache-2.0), and the board variant files under `source/` that come from the MeshCore project (MIT). The firmware binaries are built with RadioLib (MIT), U8g2 (BSD-2-Clause), NimBLE-Arduino (Apache-2.0), TinyCrypt (BSD-3-Clause), the Adafruit libraries (BSD/MIT) and the ESP32 and Adafruit nRF52 Arduino cores (LGPL-2.1). All notices are in `THIRD-PARTY-NOTICES.txt`.

Not affiliated with the MeshCore project, Heltec or Seeed Studio.
