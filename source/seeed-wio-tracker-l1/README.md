# Seeed Wio Tracker L1 / L1 Pro build

The firmware source is the same file as the Heltec T114 one: `../heltec-t114/MeshSpamTrackerT114.ino` with `mst_crypto.h`, `mst_lang.h`, `mst_nav.h`, `mst_watch.h` and `mst_radio.h`. Everything specific to the L1 is inside `#ifdef BOARD_WIO_L1`.

To build:

1. Adafruit nRF52 Arduino core 1.7.0.
2. Copy `variant_seeed_wio_tracker_l1` into the core's `variants` folder as `seeed_wio_tracker_l1`, copy `nrf52840_s140_v7.ld` into `cores/nRF5/linker`, and append `boards-entry.txt` to `boards.txt`. The board entry sets `-DBOARD_WIO_L1` and SoftDevice S140 7.3.0 (program starts at 0x27000).
3. Copy the six source files into a sketch folder (the .ino named like the folder) and compile for the board `wiol1`.
4. Libraries: RadioLib, Adafruit SH110X, Adafruit GFX, Adafruit BusIO.
5. Convert the .hex to .uf2 with the core's `uf2conv.py -f 0xADA52840`.

The variant files and the linker script come from the MeshCore project (MIT licence).

Pins used: LoRa CS 4, DIO1 1, reset 2, busy 3, receive switch 5; OLED SH1106 at I2C address 0x3D; GPS on Serial1 (receive pin 7), wake pin 0; battery ADC pin 16 with enable pin 30; user button 13; joystick 25 to 29; LED 11.

First run on a real L1 Pro (18 Dec 2026): screen, radio reception on 869 MHz, GPS fix, battery reading, button, joystick, the screens, Bluetooth, the live map and downloads work.
