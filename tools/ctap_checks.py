"""Helpers for test_usb.py. They only use example sites."""
import hashlib
import os
import threading

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2

PIN = "test-1234"
NEW_PIN = "test-5678"
SITE = "example.com"
ES256 = [{"type": "public-key", "alg": -7}]
UP_NEEDED = 2


class Checks:
    def __init__(self, device):
        self.device = device
        self.ctap = Ctap2(device)
        self.failed = []

    def run(self, name, check):
        print(f"\n== {name}")
        try:
            check()
            print("   PASS")
        except Exception as error:  # report it and keep going
            self.failed.append(name)
            print(f"   FAIL: {type(error).__name__}: {error}")

    def finish(self):
        print(f"\n{len(self.failed)} failed" + "".join(f"\n - {n}" for n in self.failed))
        return 1 if self.failed else 0


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def expect_error(codes, action):
    try:
        action()
    except CtapError as error:
        expect(error.code in codes, f"unexpected status {error.code!r}")
        return
    raise AssertionError(f"succeeded, expected {codes}")


def prompt(text):
    """Returns a keepalive callback that prints the instruction once."""
    shown = []

    def on_keepalive(status):
        if status == UP_NEEDED and not shown:
            shown.append(True)
            print(f"   >> {text}")

    return on_keepalive


def descriptor(credential):
    return {"type": "public-key", "id": credential.credential_id}


def token(ctap, pin, permission, site=SITE):
    client_pin = ClientPin(ctap)
    return client_pin.protocol, client_pin.get_pin_token(pin, permission, site)


def register(ctap, user, *, pin=None, rk=False, site=SITE, extensions=None, exclude=None):
    client_hash = os.urandom(32)
    protocol = signature = None
    if pin:
        protocol, value = token(ctap, pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, site)
        signature = protocol.authenticate(value, client_hash)
    result = ctap.make_credential(
        client_hash,
        {"id": site, "name": site},
        {"id": user.encode(), "name": user, "displayName": user.title()},
        ES256,
        exclude_list=exclude,
        extensions=extensions,
        options={"rk": True} if rk else None,
        pin_uv_param=signature,
        pin_uv_protocol=protocol.VERSION if protocol else None,
        on_keepalive=prompt(f"touch the button ONCE to register {user}"),
    )
    credential = result.auth_data.credential_data
    credential.public_key.verify(bytes(result.auth_data) + client_hash, result.att_stmt["sig"])
    return credential, result.auth_data


def login(ctap, credential=None, *, pin=None, site=SITE):
    """Returns every assertion. Checks the signature if a credential is given."""
    client_hash = os.urandom(32)
    protocol = signature = None
    if pin:
        protocol, value = token(ctap, pin, ClientPin.PERMISSION.GET_ASSERTION, site)
        signature = protocol.authenticate(value, client_hash)
    first = ctap.get_assertion(
        site,
        client_hash,
        [descriptor(credential)] if credential else None,
        pin_uv_param=signature,
        pin_uv_protocol=protocol.VERSION if protocol else None,
        on_keepalive=prompt("touch the button ONCE to log in"),
    )
    results = [first]
    for _ in range((first.number_of_credentials or 1) - 1):
        results.append(ctap.get_next_assertion())
    if credential:
        first.verify(client_hash, credential.public_key)
    return results


def cancel_registration(ctap):
    cancel = threading.Event()
    print("   (do not touch the key)")
    threading.Timer(2, cancel.set).start()
    expect_error(
        [CtapError.ERR.KEEPALIVE_CANCEL],
        lambda: ctap.make_credential(
            os.urandom(32), {"id": SITE, "name": SITE}, {"id": b"x", "name": "x"}, ES256, event=cancel
        ),
    )


def delete_credentials(ctap, pin, site):
    client_pin = ClientPin(ctap)
    value = client_pin.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    manager = CredentialManagement(ctap, client_pin.protocol, value)
    site_hash = hashlib.sha256(site.encode()).digest()
    found = manager.enumerate_creds(site_hash)
    for item in found:
        manager.delete_cred(item[CredentialManagement.RESULT.CREDENTIAL_ID])
    return len(found)
