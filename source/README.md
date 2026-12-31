# Source

- `heltec-v3/`: Heltec WiFi LoRa 32 V3 firmware (ESP32-S3 + SX1262). `MeshSpamTrackerV3.ino` plus `ble_link.h` (Bluetooth), `mst_lang.h` (the screen texts in seven languages), `mst_nav.h`, `mst_watch.h` and `mst_radio.h`, an Arduino sketch for the ESP32 Arduino core 2.0.17, board `heltec_wifi_lora_32_V3`. Libraries: RadioLib 7.1.2, U8g2 2.36.1, NimBLE-Arduino 1.4.3. It is the same file as the V4 sketch without its first line.
- `heltec-t114/`: Heltec T114 firmware (nRF52840 + SX1262 + GPS). Builds with the Adafruit nRF52 Arduino core 1.7.0 and SoftDevice S140 v6. The core has no T114 board, so copy `variant_heltec_t114` into the core's `variants` folder and append `boards-entry.txt` to its `boards.txt`. Libraries: RadioLib, Adafruit ST7735 and ST7789, Adafruit GFX, Adafruit BusIO. Convert the .hex to .uf2 with the core's `uf2conv.py -f 0xADA52840`.

- `seeed-wio-tracker-l1/`: build files for the Seeed Wio Tracker L1 and L1 Pro (nRF52840 + SX1262 + GPS + OLED). Same source file as the T114, see the README in that folder.

All firmwares only receive. None transmits on LoRa.

- `heltec-v4/`: Heltec WiFi LoRa 32 V4 firmware (ESP32-S3 + SX1262 + front-end amplifier, optional GNSS module). `MeshSpamTrackerV4.ino` plus `ble_link.h` (Bluetooth), `mst_lang.h` (the screen texts in seven languages), `mst_nav.h`, `mst_watch.h` and `mst_radio.h`, built like the V3 sketch (same core and board entry). The first line `#define BOARD_HELTEC_V4` switches the V4 parts on.
