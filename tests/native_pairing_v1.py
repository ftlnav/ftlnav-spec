"""Offline design checks. No keys, sockets, API implementation or real credentials."""

import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import threading
import unittest

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/native-pairing-v1.json").read_bytes())
FRAMES = json.loads((ROOT / "fixtures/native-pairing-v1/frames.json").read_bytes())
WIRE = Draft202012Validator(SCHEMA)
EXAMPLE = {frame["type"]: frame for frame in FRAMES}
HUB = EXAMPLE["invitation"]["hub"]
DEVICE = EXAMPLE["paired"]["device"]
SCOPE = EXAMPLE["session"]["scope"]
OTHER = "00000000-0000-4000-8000-000000000099"
NOW = 1010


def example(kind, **changes):
    return deepcopy(EXAMPLE[kind] | changes)


def canonical(value):
    # This fixture subset has ASCII strings, safe integers and no floats.
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def link(invitation):
    payload = base64.urlsafe_b64encode(canonical(invitation)).rstrip(b"=")
    return invitation["hub"]["origin"].encode() + b"/pair#" + payload


class Refusal(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Refusal(code)


def check(frame, kind):
    require(frame.get("version") == 1, "unsupported_version")
    require(frame.get("type") == kind and WIRE.is_valid(frame), "invalid_request")


def decode(data, pinned=HUB, *, carrier="file", verified_app_origin=None):
    require(carrier in {"file", "qr", "app"}, "invalid_request")
    if carrier == "app":
        require(verified_app_origin == pinned["origin"], "untrusted_hub")
    prefix = pinned["origin"].encode() + b"/pair#"
    require(data.startswith(prefix), "untrusted_hub")
    require(len(data) <= 2048, "invalid_request")
    try:
        value = json.loads(base64.b64decode(data[len(prefix) :] + b"==", b"-_"))
    except (ValueError, UnicodeError):
        raise Refusal("invalid_request") from None
    require(isinstance(value, dict), "invalid_request")
    check(value, "invitation")
    require(value["hub"] == pinned, "untrusted_hub")
    require(link(value) == data, "invalid_request")
    return value


class Model:
    """One invitation and one device. Signature/TLS verdicts are test inputs."""

    def __init__(self, invitation=None, device=DEVICE):
        invitation = invitation or EXAMPLE["invitation"]
        self.invitation_id = invitation["invitation_id"]
        self.device = device
        self.lock = threading.Lock()
        self.now = NOW
        self.state = "issued"
        self.enabled = True
        self.grant = deepcopy(SCOPE)
        self.deadline = invitation["expires_at"]
        self.secret_digest = digest(invitation["secret"])
        self.issued = 0
        self.session = None
        self.nonces = set()
        self.confirmed = False
        self.delivered = 0
        self.next_session = 9

    def authority(self):
        if not self.enabled or self.grant != SCOPE:
            self.session = None
            self.state = "blocked" if self.issued else "cancelled"
            raise Refusal("forbidden")
        require(self.state != "blocked", "approval_required")

    def live(self):
        require(self.state != "cancelled", "cancelled")
        require(self.state != "revoked", "revoked")
        require(self.now < self.deadline, "expired")

    def begin(self, frame, *, tls=True, hub_signature=True, key_proof=True):
        check(frame, "begin")
        inv = frame["invitation"]
        require(tls and inv["hub"] == self.device["hub"], "untrusted_hub")
        require(hub_signature and key_proof, "invalid_proof")
        require(digest(inv["secret"]) == self.secret_digest, "invalid_proof")
        require(inv["account_id"] == self.device["account_id"], "forbidden")
        require(inv["invitation_id"] == self.invitation_id, "forbidden")
        require(inv["scope_sha256"] == digest(SCOPE), "forbidden")
        require(
            inv["issued_at"] <= self.now < inv["expires_at"] <= inv["issued_at"] + 600, "expired"
        )
        require(inv["expires_at"] == self.deadline, "expired")
        with self.lock:
            self.live()
            self.authority()
            require(self.state != "paired", "replay")
            if self.state == "issued":
                self.attempt = digest(frame)
                binding = EXAMPLE["challenge"]["binding"] | {
                    "hub": self.device["hub"],
                    "account_id": self.device["account_id"],
                    "request_id": frame["request_id"],
                    "device_key": frame["device_key"],
                    "invitation_id": self.invitation_id,
                }
                self.challenge = example(
                    "challenge", binding=binding, expires_at=min(self.now + 120, self.deadline)
                )
                self.state = "pending"
            require(digest(frame) == self.attempt, "conflict")
            require(self.now < self.challenge["expires_at"], "expired")
            return deepcopy(self.challenge)

    def approve(self, displayed, *, owner=True):
        with self.lock:
            self.live()
            require(owner and self.state == "pending", "forbidden")
            require(displayed == self.challenge, "conflict")
            require(self.now < self.challenge["expires_at"], "expired")
            self.authority()
            self.state = "approved"
            self.reapprove_at = self.now + 86400

    def cancel(self):
        with self.lock:
            require(self.state in {"issued", "pending", "approved"}, "conflict")
            self.state = "cancelled"

    def finish(self, frame, *, key_proof=True):
        check(frame, "finish")
        with self.lock:
            self.live()
            self.authority()
            require(key_proof, "invalid_proof")
            require(self.state in {"approved", "paired"}, "approval_required")
            require(frame["challenge"] == self.challenge, "invalid_proof")
            require(self.now < self.challenge["expires_at"], "expired")
            if self.state == "paired":
                require(digest(frame) == self.consumed, "replay")
            else:
                self.consumed = digest(frame)
                self.issued += 1
                self.state = "paired"
            return example(
                "paired", device=self.device, request_id=self.challenge["binding"]["request_id"]
            )

    def revoke(self):
        with self.lock:
            require(self.state == "paired", "conflict")
            self.state = "revoked"
            self.session = None

    def use(self, frame, *, key_proof=True):
        kind = frame["type"]
        require(kind in {"session_request", "read_config", "report"}, "invalid_request")
        check(frame, kind)
        with self.lock:
            require(self.state != "revoked", "revoked")
            require(self.state == "paired", "approval_required")
            require(frame["device"] == self.device, "forbidden")
            self.authority()
            require(key_proof, "invalid_proof")
            require(self.now < self.reapprove_at, "approval_required")
            require(self.now < frame["expires_at"] <= self.now + 60, "expired")
            require(frame["nonce"] not in self.nonces, "replay")
            self.nonces.add(frame["nonce"])
            if kind == "session_request":
                session_id = f"00000000-0000-4000-8000-{self.next_session:012}"
                self.next_session += 1
                self.session = example(
                    "session",
                    device=self.device,
                    session_id=session_id,
                    nonce=frame["nonce"],
                    expires_at=min(self.now + 300, self.reapprove_at),
                    reapprove_at=self.reapprove_at,
                )
                return deepcopy(self.session)
            require(self.session and frame["session_id"] == self.session["session_id"], "forbidden")
            require(self.now < self.session["expires_at"], "expired")
            if kind == "report":
                require(frame["revision"] == self.delivered, "stale_revision")
                return frame["outcome"]
            require(frame["known_revision"] <= 1, "stale_revision")
            self.delivered = 1
            return example(
                "revision",
                device=self.device,
                nonce=frame["nonce"],
                session_id=frame["session_id"],
                valid_until=min(self.session["expires_at"], self.now + 290),
            )


def offline_allowed(cached, now, *, trustworthy_clock=True, revocation_seen=False):
    return trustworthy_clock and not revocation_seen and now < cached["valid_until"]


def race(operation, *inputs):
    """Release contenders together. Capture typed rejections, never mask other errors."""
    gate = threading.Barrier(len(inputs))

    def invoke(value):
        gate.wait(timeout=10)
        try:
            return operation(value)
        except Refusal as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=len(inputs)) as pool:
        return list(pool.map(invoke, inputs))


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.model = Model()

    def denied(self, code, operation, *args, **kwargs):
        WIRE.validate(example("error", code=code))
        with self.assertRaisesRegex(Refusal, f"^{code}$"):
            operation(*args, **kwargs)

    def approved(self):
        challenge = self.model.begin(example("begin"))
        self.assertEqual(challenge, EXAMPLE["challenge"])
        self.model.approve(challenge)
        return example("finish")

    def paired(self):
        self.assertEqual(self.model.finish(self.approved()), EXAMPLE["paired"])
        self.assertEqual(self.model.use(example("session_request")), EXAMPLE["session"])

    def test_schema_complete_closed_and_versioned(self):
        WIRE.check_schema(SCHEMA)
        self.assertEqual(set(EXAMPLE), {ref["$ref"].split("/")[-1] for ref in SCHEMA["oneOf"]})
        for frame in FRAMES:
            with self.subTest(kind=frame["type"]):
                WIRE.validate(frame)
                self.assertFalse(WIRE.is_valid(frame | {"version": 2}))
                self.assertFalse(WIRE.is_valid(frame | {"private_key": "forbidden"}))
                for field in frame:
                    self.assertFalse(WIRE.is_valid({k: v for k, v in frame.items() if k != field}))
        for invalid in [
            example("session", scope=[]),
            example("session", scope=SCOPE * 2),
            example("begin", invitation=example("invitation", refresh_token="forbidden")),
            example("invitation", secret="short"),
            example("invitation", secret="0" * 64 + "\n"),
            example("finish", signature="bad"),
            example("report", outcome="diagnostic dump"),
            example("error", code="unknown"),
        ]:
            self.assertFalse(WIRE.is_valid(invalid))

    def test_carrier_bytes_and_secret_allowlist(self):
        inv = example("invitation")
        self.assertEqual(
            set(inv),
            {
                "version",
                "type",
                "hub",
                "account_id",
                "invitation_id",
                "scope_sha256",
                "issued_at",
                "expires_at",
                "secret",
                "signature",
            },
        )
        self.assertEqual(set(inv["hub"]), {"id", "origin"})
        self.assertEqual(inv["secret"], "0" * 64)
        self.assertTrue(inv["hub"]["origin"].endswith(".invalid"))
        uri = link(inv)
        # Byte transports only. No operating system dispatch, camera or QR codec.
        for carrier in ("app", "file", "qr"):
            self.assertEqual(decode(uri, carrier=carrier, verified_app_origin=HUB["origin"]), inv)
        for bad in (uri + b"=", uri + b"\n", uri + b"#next", uri[:100]):
            self.denied("invalid_request", decode, bad)
        for bad in (
            uri.replace(b"https:", b"custom:"),
            uri.replace(b"hub.", b"else."),
            uri.replace(b"/pair#", b"/pair?redirect=else#"),
        ):
            self.denied("untrusted_hub", decode, bad)

    def test_canonical_port_boundaries(self):
        def invitation(port):
            return example("invitation", hub=HUB | {"origin": HUB["origin"] + ":" + port})

        for port in (
            "1",
            "442",
            "444",
            "4430",
            "8443",
            "10000",
            "59999",
            "60000",
            "64999",
            "65000",
            "65499",
            "65500",
            "65529",
            "65530",
            "65535",
        ):
            with self.subTest(port=port):
                WIRE.validate(invitation(port))
        for port in (
            "",
            "0",
            "00",
            "0443",
            "08443",
            "443",
            "+1",
            "-1",
            "65536",
            "99999",
            "100000",
            "443/",
            "8443:1",
            "8433\n",
        ):
            with self.subTest(port=port):
                self.assertFalse(WIRE.is_valid(invitation(port)))

    def test_port_pinning_and_verified_dispatch(self):
        pinned = HUB | {"origin": HUB["origin"] + ":8443"}
        wrong = HUB | {"origin": HUB["origin"] + ":9443"}
        inv = example("invitation", hub=pinned)
        uri = link(inv)
        for carrier in ("file", "qr"):
            self.assertEqual(decode(uri, pinned, carrier=carrier), inv)
        self.assertEqual(
            decode(uri, pinned, carrier="app", verified_app_origin=pinned["origin"]), inv
        )
        for unverified in (None, HUB["origin"], wrong["origin"]):
            self.denied(
                "untrusted_hub", decode, uri, pinned, carrier="app", verified_app_origin=unverified
            )
        for alternate in (HUB, wrong):
            self.denied("untrusted_hub", decode, uri, alternate)
            # Substituting only the outer origin cannot change the signed invitation.
            forged = uri.replace(pinned["origin"].encode(), alternate["origin"].encode())
            self.denied("untrusted_hub", decode, forged, alternate)
        device = DEVICE | {"hub": pinned}
        model = Model(inv, device)
        for alternate in (HUB, wrong):
            claim = example("begin", invitation=inv | {"hub": alternate})
            self.denied("untrusted_hub", model.begin, claim)
        challenge = model.begin(example("begin", invitation=inv))
        self.assertEqual(challenge["binding"]["hub"], pinned)
        model.approve(challenge)
        receipt = model.finish(example("finish", challenge=challenge))
        self.assertEqual(receipt["device"], device)
        self.denied("forbidden", model.use, example("session_request"))
        session = model.use(example("session_request", device=device))
        self.assertEqual(session["device"]["hub"], pinned)
        self.denied("forbidden", model.use, example("read_config", device=DEVICE | {"hub": wrong}))
        self.assertEqual(model.use(example("read_config", device=device))["device"], device)

    def test_wrong_origin_hub_account_scope_secret_and_proof(self):
        request = example("begin")
        for change, code in [
            ({"hub": HUB | {"origin": "https://other.example.invalid"}}, "untrusted_hub"),
            ({"hub": HUB | {"id": OTHER}}, "untrusted_hub"),
            ({"account_id": OTHER}, "forbidden"),
            ({"invitation_id": OTHER}, "forbidden"),
            ({"scope_sha256": "f" * 64}, "forbidden"),
            ({"secret": "f" * 64}, "invalid_proof"),
        ]:
            self.denied(
                code, self.model.begin, request | {"invitation": example("invitation", **change)}
            )
        self.denied("untrusted_hub", self.model.begin, request, tls=False)
        self.denied("invalid_proof", self.model.begin, request, hub_signature=False)
        self.denied("invalid_proof", self.model.begin, request, key_proof=False)
        self.assertEqual(self.model.state, "issued")

    def test_expiry_at_boundary_and_no_extension(self):
        self.model.now = 1599
        challenge = self.model.begin(example("begin"))
        self.assertEqual(challenge["expires_at"], 1600)
        self.model.approve(challenge)
        self.model.now = 1600
        self.denied("expired", self.model.finish, example("finish", challenge=challenge))
        self.denied("expired", self.model.begin, example("begin"))
        self.assertEqual(self.model.issued, 0)

    def test_challenge_expiry_before_invitation(self):
        finish = self.approved()
        self.model.now = 1130
        self.denied("expired", self.model.finish, finish)
        self.denied("expired", self.model.begin, example("begin"))

    def test_approval_and_binding(self):
        original = self.model.begin(example("begin"))
        self.denied("approval_required", self.model.finish, example("finish"))
        self.denied("forbidden", self.model.approve, original, owner=False)
        self.denied("conflict", self.model.approve, original | {"comparison_code": "111111"})
        self.model.approve(original)
        self.denied("invalid_proof", self.model.finish, example("finish"), key_proof=False)
        for field, value in [
            ("account_id", OTHER),
            ("invitation_id", OTHER),
            ("request_id", OTHER),
            ("hub", HUB | {"id": OTHER}),
            ("device_key", "9" * 64),
            ("scope", [SCOPE[0] | {"grant_id": OTHER}]),
        ]:
            changed = original | {"binding": original["binding"] | {field: value}}
            self.denied("invalid_proof", self.model.finish, example("finish", challenge=changed))
        for change in [{"nonce": "a" * 64}, {"expires_at": 1150}, {"signature": "a" * 128}]:
            self.denied(
                "invalid_proof", self.model.finish, example("finish", challenge=original | change)
            )
        self.assertEqual(self.model.issued, 0)

    def test_cancel_before_or_after_approval(self):
        for state in ("issued", "pending", "approved"):
            model = Model()
            if state != "issued":
                challenge = model.begin(example("begin"))
                if state == "approved":
                    model.approve(challenge)
            model.cancel()
            self.denied("cancelled", model.begin, example("begin"))
            self.denied("cancelled", model.finish, example("finish"))
            self.assertEqual(model.issued, 0)

    def test_concurrent_claim_and_atomic_consume_with_lost_reply(self):
        claims = [example("begin"), example("begin", device_key="7" * 64, request_id=OTHER)]
        results = race(self.model.begin, *claims)
        self.assertEqual(results.count("conflict"), 1)
        winner = 1 - results.index("conflict")
        challenge = results[winner]
        self.assertEqual(challenge, self.model.begin(claims[winner]))
        self.model.approve(challenge)
        finish = example("finish", challenge=challenge)
        responses = race(self.model.finish, *[deepcopy(finish) for _ in range(8)])
        self.assertEqual(responses, [self.model.finish(finish)] * 8)
        self.assertEqual(self.model.issued, 1)
        self.assertIsNone(self.model.session)
        self.denied("replay", self.model.begin, claims[winner])
        self.denied("replay", self.model.finish, finish | {"signature": "8" * 128})
        self.denied("conflict", self.model.cancel)

    def test_scope_loss_before_commit(self):
        finish = self.approved()
        self.model.grant = []
        self.denied("forbidden", self.model.finish, finish)
        self.assertEqual(self.model.issued, 0)

    def test_device_isolation_replay_revision_and_report(self):
        self.paired()
        read = example("read_config")
        for changed in [
            DEVICE | {"hub": HUB | {"id": OTHER}},
            DEVICE | {"account_id": OTHER},
            DEVICE | {"device_id": OTHER},
        ]:
            self.denied("forbidden", self.model.use, read | {"device": changed})
        self.denied("invalid_proof", self.model.use, read, key_proof=False)
        self.denied("replay", self.model.use, example("session_request"))
        self.denied("stale_revision", self.model.use, example("report", nonce="a" * 64))
        self.assertEqual(self.model.use(read), EXAMPLE["revision"])
        self.denied("replay", self.model.use, read)
        self.assertEqual(self.model.use(example("report")), "applied")
        self.denied("stale_revision", self.model.use, example("report", revision=2, nonce="d" * 64))
        self.denied(
            "stale_revision", self.model.use, read | {"known_revision": 2, "nonce": "e" * 64}
        )
        self.model.grant = []
        self.denied("forbidden", self.model.use, read)
        self.model.grant = deepcopy(SCOPE)
        self.denied("approval_required", self.model.use, example("session_request", nonce="1" * 64))
        self.assertIsNone(self.model.session)

    def test_account_disable_blocks_access_until_explicit_approval(self):
        self.paired()
        self.model.enabled = False
        self.denied("forbidden", self.model.use, example("read_config"))
        self.model.enabled = True
        self.denied("approval_required", self.model.use, example("read_config"))
        self.assertIsNone(self.model.session)

    def test_renewal_offline_and_reapproval_deadlines(self):
        self.paired()
        cached = self.model.use(example("read_config"))
        self.assertTrue(offline_allowed(cached, 1299))
        self.assertFalse(offline_allowed(cached, 1300))
        self.assertFalse(offline_allowed(cached, 1011, trustworthy_clock=False))
        self.assertFalse(offline_allowed(cached, 1011, revocation_seen=True))
        self.model.now = 1310
        self.denied(
            "expired", self.model.use, example("read_config", expires_at=1370, nonce="7" * 64)
        )
        renewed = self.model.use(example("session_request", expires_at=1370, nonce="9" * 64))
        self.assertNotEqual(renewed["session_id"], EXAMPLE["session"]["session_id"])
        self.denied(
            "forbidden", self.model.use, example("read_config", expires_at=1370, nonce="a" * 64)
        )
        new_read = example(
            "read_config", session_id=renewed["session_id"], expires_at=1370, nonce="b" * 64
        )
        self.assertEqual(self.model.use(new_read)["session_id"], renewed["session_id"])
        self.model.now = renewed["reapprove_at"]
        self.denied(
            "approval_required",
            self.model.use,
            example("session_request", expires_at=self.model.now + 60, nonce="c" * 64),
        )

    def test_revocation_blocks_retry_and_recovery_does_not_resurrect(self):
        self.paired()
        self.model.revoke()
        self.denied("revoked", self.model.finish, example("finish"))
        self.denied("revoked", self.model.use, example("read_config"))
        self.denied("revoked", self.model.use, example("session_request"))
        self.assertFalse(self.model.confirmed)
        self.model.confirmed = True  # Separate synthetic Outpost acknowledgement.
        self.denied("revoked", self.model.use, example("report"))
        self.assertEqual(self.model.issued, 1)

        fresh = example("invitation", invitation_id=OTHER, secret="b" * 64)
        device = DEVICE | {"device_id": "00000000-0000-4000-8000-000000000098"}
        replacement = Model(fresh, device)
        self.denied("invalid_proof", replacement.begin, example("begin"))
        claim = example("begin", invitation=fresh, device_key="c" * 64, request_id=OTHER)
        challenge = replacement.begin(claim)
        replacement.approve(challenge)
        receipt = replacement.finish(example("finish", challenge=challenge))
        self.assertEqual(receipt["device"], device)
        self.denied("forbidden", replacement.use, example("session_request"))
        self.assertEqual(
            replacement.use(example("session_request", device=device))["device"], device
        )
        self.denied("revoked", self.model.use, example("session_request"))

    def test_cancellation_and_consumption_are_serialized(self):
        finish = self.approved()

        def compete(action):
            if action == "cancel":
                self.model.cancel()
                return "cancel"
            return self.model.finish(finish)["type"]

        outcomes = race(compete, "cancel", "finish")
        self.assertIn(outcomes, [["cancel", "cancelled"], ["conflict", "paired"]])
        self.assertEqual(self.model.issued, int(self.model.state == "paired"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
