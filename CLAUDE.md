# FIDO2 USB security key

Simple FIDO2 implementation for an ESP32-S3 USB dongle with an LCD. It is a proof of
concept that shows the user what happens inside the device, so the **console and the
LCD are core parts** of the project.

## Protocol

- [CTAP 2.1](https://fidoalliance.org/specs/fido-v2.1-rd-20201208/fido-client-to-authenticator-protocol-v2.1-rd-20201208.html)
- USB only (CTAPHID)

## Stack

- C
- ESP-IDF v6.0.2
- TinyUSB (HID and serial console)
- LVGL 9 (UI)
- PSA Crypto and TinyCBOR

## Commands

| Task | Command |
|---|---|
| Build | `idf.py build` |
| Flash | `idf.py -p /dev/ttyACM0 flash` |
| Debug | `idf.py -p /dev/ttyACM0 monitor --no-reset` |
| Secured firmware | `tools/secure.sh` (see `README.md`) |

`sdkconfig` is generated. Change `sdkconfig.defaults`, delete `sdkconfig` and build
again.

## Structure

| Files in `main/` | Responsibility |
|---|---|
| `main` | Startup |
| `usb`, `fhid`, `ctaphid` | USB descriptors, HID callbacks and message framing |
| `ctap2` | CTAP2 commands |
| `client_pin`, `cred_mgmt` | Browser PIN and passkey management |
| `uv`, `button` | Button PIN and user presence |
| `credential` | Credential storage |
| `fcrypto`, `cbor_util` | Crypto and CBOR helpers |
| `lcd`, `esp_lcd_st7735` | Screens and display driver |
| `console`, `trace` | Serial console and packet trace |

## Safety rules

- Never burn eFuses, flash the board, run the hardware tests or build the secured
  firmware. The user does it.
- A normal build must keep flash encryption and Secure Boot off.
- A secured board must still accept signed firmware over USB and keep its console.
- Never print or commit PINs, tokens or private keys.
- Do not change the layout of data already stored in NVS: existing credentials must
  keep working.

## Code guidelines

- Keep it simple: no extra complexity or unrequested features
- Keep embedded constraints in mind and optimize the use of resources
- Prefer descriptive names over short ones, except in small obvious scopes such as
  counters and indexes
- Simple APIs that distribute complexity
- Modules grouped by function
- Clean, organized and bug-resilient code
- Comment only code that may be ambiguous or confusing
- Comment format: `// Comment`

## UI guidelines

- Limited screen size (160x80)
- Use suitable text modes for long text, such as scrolling
- Prefer font icons over images
- Simple, functional interfaces
