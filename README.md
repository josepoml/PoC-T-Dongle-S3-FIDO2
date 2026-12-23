# FIDO2 USB security key for ESP32-S3

A FIDO2 (CTAP 2.1) security key for the T-Dongle-S3 (esp32-s3) with the LCD. The screen
and a serial console show what happens inside the key on every request.

> [!WARNING]
> **Proof of concept: security is not guaranteed.** It has not been audited or
> certified. By default, private keys are stored unencrypted in flash. Do not make
> it the only way into an account you care about.

- Passkeys and second-factor logins (ES256), up to 32 credentials
- Two PINs: one typed in the browser, one entered with the button
- Optional flash encryption and Secure Boot with your own keys
- Written in C with ESP-IDF, TinyUSB and LVGL

## Setup

1. Install [ESP-IDF v6.0.2](https://docs.espressif.com/projects/esp-idf/en/v6.0/esp32s3/get-started/index.html).
2. Load it in every new terminal: `. $IDF_PATH/export.sh`

## Build and flash

To enter **download mode**, unplug the key, hold its button, plug it in and release.
Then run:

```bash
idf.py -p /dev/ttyACM0 flash
```

Replug the key to start it. The first time, it asks for a button PIN: press for the
next digit, hold until the border turns green to accept it.

When the border blinks, press the button to approve the request.

## Debug

```bash
idf.py -p /dev/ttyACM0 monitor --no-reset
```

Type `help` for the commands and press `Ctrl+]` to exit.

| Command                  | What it does                   |
| ------------------------ | ------------------------------ |
| `status`                 | PINs, storage and memory       |
| `creds`                  | Stored credentials             |
| `trace on` / `trace off` | Shows every USB packet         |
| `pin`                    | Sets or changes the button PIN |
| `wipe`                   | Erases credentials and PINs    |

## Security features

| Feature          | What it does                            |
| ---------------- | --------------------------------------- |
| Flash encryption | A copy of the flash cannot be read      |
| NVS encryption   | The same, for credentials and PINs      |
| Secure Boot      | Only firmware signed with your key runs |

Flashing over USB and the console are designed to keep working, but only signed
firmware will start.

> [!CAUTION]
> **`burn-keys` and `install` are permanent**, and `install` erases all
> credentials and PINs.

**1. Create your keys and build**

```bash
tools/secure.sh keys
tools/secure.sh build
```

The keys are saved in `secure_keys/`, which git ignores. Back it up offline:

- `sign1.pem` signs your firmware and `sign2.pem` is a spare. **If you lose both,
  you can never update the key again.**
- `flash.bin` encrypts the flash. Nobody else should have it.

**2. Write them to the chip and install** (in download mode)

```bash
tools/secure.sh burn-keys
tools/secure.sh install
```

Replug the key and **do not unplug it** until the screen turns on. The first start
encrypts the flash and can take a minute.

**3. Update and debug from then on**

```bash
tools/secure.sh build
tools/secure.sh update    # in download mode
tools/secure.sh monitor
```

If `sign1.pem` is lost, set `CONFIG_SECURE_BOOT_SIGNING_KEY` to
`secure_keys/sign2.pem` in `sdkconfig.secure`.

**Limits:** download mode stays open so that you can update. Someone holding the key
can erase it, but should not be able to read it or run their own firmware. It does
not protect against lab attacks on the chip.
