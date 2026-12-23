#!/usr/bin/env python3
"""USB checks for the key.

  python tools/test_usb.py            set PIN, register, log in, manage passkeys
  python tools/test_usb.py --lockout  also enter wrong PINs (needs a replug)
  python tools/test_usb.py --reset    ERASES EVERYTHING on the key

The main run needs a key without a browser PIN, and leaves PIN "test-5678" set.
"""
import argparse
import sys

from ctap_checks import (
    NEW_PIN, PIN, SITE, Checks, cancel_registration, delete_credentials,
    descriptor, expect, expect_error, login, prompt, register, token,
)
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CtapHidDevice

ERR = CtapError.ERR


def find_device():
    for device in CtapHidDevice.list_devices():
        if device.descriptor.vid == 0xFF11 and device.descriptor.pid == 0x4001:
            return device
    sys.exit("Key not found (USB ff11:4001). Check the cable and the udev rules.")


def reset():
    if input("This ERASES all credentials and PINs. Type ERASE to go on: ") != "ERASE":
        sys.exit("Nothing changed")
    input("Unplug the key, plug it back, then press Enter within 10 seconds: ")
    Ctap2(find_device()).reset(on_keepalive=prompt("touch the button to erase"))
    print("Erased")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--lockout", action="store_true")
    args = parser.parse_args()
    if args.reset:
        return reset()

    checks = Checks(find_device())
    ctap = checks.ctap
    if ctap.info.options.get("clientPin"):
        sys.exit("A browser PIN is already set. Use a key without one, or run --reset first.")
    print("This sets a browser PIN on the key, which only a reset can remove.")
    if input("Type yes to go on: ") != "yes":
        sys.exit("Nothing changed")
    saved = {}

    def info():
        i = ctap.get_info()
        print(f"   versions={i.versions} extensions={i.extensions}\n   options={i.options}")
        expect("FIDO_2_1" in i.versions, "FIDO_2_1 missing")
        expect(list(i.pin_uv_protocols) == [2, 1], "wrong PIN protocols")

    def ping():
        for size in (0, 1, 57, 58, 500, 1024):
            data = bytes(n & 0xFF for n in range(size))
            expect(checks.device.call(0x01, data) == data, f"{size} bytes came back changed")

    def pins():
        client_pin = ClientPin(ctap)
        client_pin.set_pin(PIN)
        expect_error([ERR.PIN_INVALID], lambda: token(ctap, "wrong-pin", 1))
        client_pin.change_pin(PIN, NEW_PIN)
        expect(client_pin.get_pin_retries()[0] == 8, "retries were not restored")

    def second_factor():
        saved["key"], _ = register(ctap, "second-factor")
        result = login(ctap, saved["key"])[0]
        expect(result.auth_data.is_user_present(), "user presence missing")
        expect(not result.auth_data.is_user_verified(), "claims verification without a PIN")

    def excluded():
        expect_error([ERR.CREDENTIAL_EXCLUDED],
                     lambda: register(ctap, "second-factor", exclude=[descriptor(saved["key"])]))

    def silent_probe():
        # Must answer without a touch, whether or not the credential exists
        found = ctap.get_assertion(SITE, bytes(32), [descriptor(saved["key"])], options={"up": False})
        expect(not found.auth_data.is_user_present(), "claims presence without a touch")
        expect_error([ERR.NO_CREDENTIALS], lambda: ctap.get_assertion(
            SITE, bytes(32), [{"type": "public-key", "id": bytes(16)}], options={"up": False}))

    def passkeys():
        expect_error([ERR.PUAT_REQUIRED], lambda: register(ctap, "nobody", rk=True))
        for user in ("alice", "bob"):
            register(ctap, user, pin=NEW_PIN, rk=True)
        users = [a.user["name"] for a in login(ctap, pin=NEW_PIN)]
        print(f"   accounts: {users}")
        expect(users == ["bob", "alice"], "expected both accounts, newest first")

    def extensions():
        _, data = register(ctap, "carol", pin=NEW_PIN, rk=True,
                           extensions={"credProtect": 3, "hmac-secret": True})
        expect(data.extensions == {"credProtect": 3, "hmac-secret": True}, f"got {data.extensions}")

    def manage():
        count = delete_credentials(ctap, NEW_PIN, SITE)
        expect(count == 3, f"expected 3 passkeys, found {count}")
        expect_error([ERR.NO_CREDENTIALS], lambda: login(ctap, pin=NEW_PIN))

    def button_pin():
        if not ctap.get_info().options.get("uv"):
            print("   skipped: no button PIN on this key")
            return
        value = ClientPin(ctap).get_uv_token(
            ClientPin.PERMISSION.GET_ASSERTION, SITE, on_keepalive=prompt("enter the button PIN on the key"))
        expect(len(value) == 32, "bad token")

    def lockout():
        for expected in (ERR.PIN_INVALID, ERR.PIN_INVALID, ERR.PIN_AUTH_BLOCKED):
            expect_error([expected], lambda: token(ctap, "wrong-pin", 1))
        expect_error([ERR.PIN_AUTH_BLOCKED], lambda: token(ctap, NEW_PIN, 1))
        print("   Replug the key now: the right PIN must work again")

    checks.run("GetInfo", info)
    checks.run("PING sizes", ping)
    checks.run("Set and change the browser PIN", pins)
    checks.run("Second factor: register and log in, one touch each", second_factor)
    checks.run("Already registered", excluded)
    checks.run("Silent probe (no touch)", silent_probe)
    checks.run("Cancel", lambda: cancel_registration(ctap))
    checks.run("Passkeys with two accounts", passkeys)
    checks.run("credProtect and hmac-secret", extensions)
    checks.run("List and delete passkeys", manage)
    checks.run("Token with the button PIN", button_pin)
    if args.lockout:
        checks.run("Three wrong PINs", lockout)
    return checks.finish()


if __name__ == "__main__":
    sys.exit(main())
