"""Writes the audit/* conformance cases, with the Python standard library only.

Nothing here reads or runs the PHP package. Expected values come from two
places: text typed into this file, and hashes and HMACs computed from that text
with hashlib and hmac. A change that makes the package disagree with these files
is a change of contract, not a fixture to regenerate.

    python tests/fixtures/generate.py          # write
    python tests/fixtures/generate.py --check  # fail if the files differ
"""

import copy
import hashlib
import hmac
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent / "suites" / "audit"
SINCE = "0.70.0"
GENESIS = "0" * 64
APP_KEY = bytes([0x6B]) * 32


def canon(value):
    """Keys in UTF-8 byte order, no spaces, nothing escaped that need not be."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha(previous, body):
    return hashlib.sha256((previous + "\n" + body).encode("utf-8")).hexdigest()


def digest(salt_hex, slot, value_text):
    return hmac.new(bytes.fromhex(salt_hex), (slot + "\n" + value_text).encode("utf-8"), hashlib.sha256).hexdigest()


def head_mac(chain, seq, head, pruned=0, key=APP_KEY):
    derived = hmac.new(key, b"fancy-audit-log.head", hashlib.sha256).digest()
    return hmac.new(derived, f"{chain}\n{seq}\n{head}\n{pruned}".encode("utf-8"), hashlib.sha256).hexdigest()


def entry_mac(chain, seq, entry_hash, key=APP_KEY):
    derived = hmac.new(key, b"fancy-audit-log.entry", hashlib.sha256).digest()
    return hmac.new(derived, f"{chain}\n{seq}\n{entry_hash}".encode("utf-8"), hashlib.sha256).hexdigest()


def salt(n):
    return format(n, "02x") * 32


def write(name, title, contract, cases, notes):
    ids = [c["id"] for c in cases]
    assert ids == sorted(ids) and len(set(ids)) == len(ids), name
    manifest = {
        "$schema": "../../../schema/suite-manifest.schema.json",
        "suite": f"audit/{name}",
        "title": title,
        "since": SINCE,
        "caseFormat": "table",
        "cases": "cases.json",
        "contract": {
            **contract,
            "reference": "authored",
            "referenceNote": "Authored from the fancy-audit-log/1 contract. Bodies are typed out; hashes and HMACs were computed by the Python standard library from the typed text, never by an implementation.",
            "implementations": [{"language": "php", "package": "particle-academy/fancy-audit-log"}],
        },
        "notes": notes,
    }
    table = {"$schema": "../../../schema/case-table.schema.json", "suite": f"audit/{name}", "cases": cases}
    out = {}
    for file, data in (("manifest.json", manifest), ("cases.json", table)):
        out[ROOT / name / file] = json.dumps(data, indent=4, ensure_ascii=True) + "\n"
    return out


def case(number, slug, title, fn, given, expected, tags=(), notes=None):
    row = {"id": f"{number:04d}-{slug}", "title": title, "since": SINCE, "tags": list(tags) or ["control"], "fn": fn,
           "input": given, "expected": expected}
    if notes:
        row["notes"] = notes
    return row


# --------------------------------------------------------------- audit/body

ID = "5f0c1e2d3b4a59687766554433221100"
AT = "2026-12-24T10:15:30.123456Z"
SEALED = "2026-12-24T10:15:30.140210Z"

OFF = {"ip": {"state": "off", "value": None}, "userAgent": {"state": "off", "value": None}}
NONE = {"ip": {"state": "none", "value": None}, "userAgent": {"state": "none", "value": None}}
NET_OFF = '{"ip":{"digest":null,"state":"off"},"userAgent":{"digest":null,"state":"off"}}'
NET_NONE = '{"ip":{"digest":null,"state":"none"},"userAgent":{"digest":null,"state":"none"}}'
SYSTEM = {"kind": "system", "id": "nightly-billing"}


def body_input(**over):
    given = {
        "id": ID, "chain": "t:42", "seq": 1, "previous": GENESIS, "at": AT, "sealedAt": SEALED,
        "act": "action", "event": "invoice.voided", "outcome": "succeeded",
        "actor": SYSTEM, "onBehalfOf": None, "subject": None, "personTypes": ["user"],
        "network": NONE, "payload": "{}", "whose": {}, "approval": None, "corrects": None, "salts": {},
    }
    given.update(over)
    return given


def body_text(actor='{"digest":null,"id":"nightly-billing","kind":"system"}', approval="null", chain="t:42", corrects="null",
              act="action", event="invoice.voided", network=NET_NONE, behalf="null", outcome="succeeded", payload="{}",
              personal="null", redacted="[]", seq="1", subject="null"):
    """The canonical body, typed in key order. Each argument is JSON text, not a value."""
    return (
        '{"act":"' + act + '","actor":' + actor + ',"approval":' + approval + ',"at":"' + AT + '","chain":"' + chain
        + '","corrects":' + corrects + ',"event":"' + event + '","id":"' + ID + '","network":' + network
        + ',"onBehalfOf":' + behalf + ',"outcome":"' + outcome + '","payload":' + payload + ',"payloadPersonal":' + personal
        + ',"purpose":"fancy-audit-log","redacted":' + redacted + ',"sealedAt":"' + SEALED + '","seq":' + seq
        + ',"subject":' + subject + ',"v":1}'
    )


def body_suite():
    rows = []

    def add(slug, title, given, text, tags=(), notes=None):
        rows.append(case(len(rows) + 1, slug, title, "body", given,
                         {"body": text, "hash": sha(given["previous"], text)}, tags, notes))

    add("smallest", "the smallest entry: a named job, no subject, empty payload is an empty object", body_input(), body_text())

    ada = '{"id":"7","name":"Ada Example","type":"user"}'
    grace = '{"id":"9","type":"user"}'
    s = {"actor": salt(1), "subject": salt(2), "ip": salt(3), "userAgent": salt(4), "payload:email": salt(5)}
    full = body_input(
        seq=18, previous="ab" * 32, act="correction", outcome="failed",
        actor={"kind": "person", "type": "user", "id": "7", "name": "Ada Example"},
        subject={"type": "user", "id": "9"},
        network={"ip": {"state": "recorded", "value": "203.0.113.7"}, "userAgent": {"state": "recorded", "value": "Example/1.0"}},
        payload='{"reason":"Duplicate","email":"grace@example.com","card":{"apiKey":"abc"}}',
        approval={"id": "aa" * 16, "status": "verified", "reason": None}, corrects="bb" * 16, salts=s)
    add("every-field", "every field filled", full, body_text(
        act="correction", outcome="failed", seq="18",
        actor='{"digest":"' + digest(s["actor"], "actor", ada) + '","id":null,"kind":"person"}',
        approval='{"id":"' + "aa" * 16 + '","reason":null,"status":"verified"}', corrects='"' + "bb" * 16 + '"',
        network='{"ip":{"digest":"' + digest(s["ip"], "ip", '"203.0.113.7"') + '","state":"recorded"},"userAgent":{"digest":"'
                + digest(s["userAgent"], "userAgent", '"Example/1.0"') + '","state":"recorded"}}',
        payload='{"card":{"apiKey":"[redacted]"},"email":"[personal]","reason":"Duplicate"}',
        personal='{"email":"' + digest(s["payload:email"], "payload:email", '"grace@example.com"') + '"}',
        redacted='["card.apiKey"]',
        subject='{"digest":"' + digest(s["subject"], "subject", grace) + '","id":null,"type":"user"}'), ["personal"])

    noname = '{"id":"7","name":null,"type":"user"}'
    add("actor-person", "a person is a digest; the id is not in the body",
        body_input(actor={"kind": "person", "type": "user", "id": "7", "name": None}, salts={"actor": salt(1)}),
        body_text(actor='{"digest":"' + digest(salt(1), "actor", noname) + '","id":null,"kind":"person"}'), ["actor"])
    add("actor-unknown", "nobody could be named", body_input(actor={"kind": "unknown"}),
        body_text(actor='{"digest":null,"id":null,"kind":"unknown"}'), ["actor"])
    add("actor-resolver-failed", "the resolver threw, so the reason is recorded",
        body_input(actor={"kind": "unknown", "reason": "resolver_failed"}),
        body_text(actor='{"digest":null,"id":null,"kind":"unknown","reason":"resolver_failed"}'), ["actor"])
    add("agent-for-person", "an agent in clear, the person it acts for as a digest",
        body_input(actor={"kind": "agent", "id": "agent-3"}, onBehalfOf={"kind": "person", "type": "user", "id": "7", "name": None},
                   salts={"onBehalfOf": salt(6)}),
        body_text(actor='{"digest":null,"id":"agent-3","kind":"agent"}',
                  behalf='{"digest":"' + digest(salt(6), "onBehalfOf", noname) + '","id":null,"kind":"person"}'), ["actor"])
    add("agent-for-account", "an agent acting for an account, which is not a person",
        body_input(actor={"kind": "agent", "id": "agent-3"}, onBehalfOf={"kind": "account", "id": "acme"}),
        body_text(actor='{"digest":null,"id":"agent-3","kind":"agent"}',
                  behalf='{"digest":null,"id":"acme","kind":"account"}'), ["actor"])
    add("agent-for-unknown", "an agent whose resolver names nobody acts for unknown, not for null",
        body_input(actor={"kind": "agent", "id": "agent-3"}),
        body_text(actor='{"digest":null,"id":"agent-3","kind":"agent"}',
                  behalf='{"digest":null,"id":null,"kind":"unknown"}'), ["actor"])
    add("network-off", "switched off is not the same fact as no request", body_input(network=OFF), body_text(network=NET_OFF), ["network"])
    add("subject-thing", "a subject that is not a person stays in clear", body_input(subject={"type": "invoice", "id": "981"}),
        body_text(subject='{"digest":null,"id":"981","type":"invoice"}'))
    bob = '{"id":"8","type":"user"}'
    add("named-owner", "a value the app says whose it is: the person is digested with it, whatever the key is called, and the other one stays plain",
        body_input(payload='{"customer":{"note":"left at the door"},"email":"ada@example.com","n":1}', whose={"customer.note": {"type": "user", "id": "8"}},
                   salts={"named:customer.note": salt(7), "payload:email": salt(5)}),
        body_text(payload='{"customer":{"note":"[personal]"},"email":"[personal]","n":1}',
                  personal='{"customer.note":{"digest":"' + digest(salt(7), "named:customer.note", '{"person":' + bob + ',"value":"left at the door"}')
                           + '","named":true},"email":"' + digest(salt(5), "payload:email", '"ada@example.com"') + '"}'), ["personal"])
    add("named-owner-of-an-object", "an object with an owner is one value",
        body_input(payload='{"customer":{"email":"bob@example.com","note":"x"}}', whose={"customer": {"type": "user", "id": "8"}}, salts={"named:customer": salt(7)}),
        body_text(payload='{"customer":"[personal]"}',
                  personal='{"customer":{"digest":"' + digest(salt(7), "named:customer", '{"person":' + bob + ',"value":{"email":"bob@example.com","note":"x"}}')
                           + '","named":true}}'), ["personal"])
    add("hostile-keys", "keys named like body fields are ordinary payload data",
        body_input(payload='{"actor":"root","seq":99,"hash":"x","approval":"y","__proto__":{"admin":true},"0":"a","":"b"}'),
        body_text(payload='{"":"b","0":"a","__proto__":{"admin":true},"actor":"root","approval":"y","hash":"x","seq":99}'), ["hostile"])
    add("numeric-keys", "an object with the keys 0 and 1 is an object; a list is a list; an empty object is not an empty list",
        body_input(payload='{"o":{"0":"a","1":"b"},"l":["a","b"],"eo":{},"el":[]}'),
        body_text(payload='{"el":[],"eo":{},"l":["a","b"],"o":{"0":"a","1":"b"}}'), ["hostile"])
    odd = "a\u202eb\U000E0041c\u2028d\ufe0f"
    add("hidden-characters", "direction controls, tag characters and line separators are kept and not escaped",
        body_input(payload=json.dumps({"note": odd})), body_text(payload='{"note":"' + odd + '"}'), ["hostile"])
    add("nul-in-value", "a NUL in a value is escaped by JSON", body_input(payload='{"note":"a\\u0000b"}'),
        body_text(payload='{"note":"a\\u0000b"}'), ["hostile"])
    add("nul-in-key", "a NUL in a key becomes U+FFFD, and two keys that become equal are both kept",
        body_input(payload='{"\\u0000k":1,"\\ufffdk":2}'), body_text(payload='{"\ufffdk":1,"\ufffdk~2":2}'), ["hostile"])
    add("numbers", "a decimal or an integer beyond 2^53 - 1 becomes a string; the largest safe integer does not",
        body_input(payload='{"a":1.5,"b":9007199254740991,"c":9007199254740993,"d":-9007199254740992,"e":0.1,"f":1e21,"g":1e-7,"h":123456.789}'),
        body_text(payload='{"a":"1.5","b":9007199254740991,"c":"9007199254740993","d":"-9007199254740992","e":"0.1","f":"1e+21","g":"1e-7","h":"123456.789"}'),
        ["numbers"], "Decimals are printed as ECMAScript's Number::toString prints them, so a Node port gets the same bytes.")
    return write("body", "The hashed body of an audit entry, and its chain hash", {
        "summary": "Contract fancy-audit-log/1. The body is canonical JSON (UTF-8 byte-sorted keys, no whitespace, nothing escaped that need not be, no floats); hash = sha256(previous + LF + body). The person behind actor, onBehalfOf or subject, an IP, a user agent and a personal payload value appear only as digests. In payloadPersonal a digest is plain, or {digest, named: true} when the app said whose the value is.",
        "functions": {"body": "{id, chain, seq, previous, at, sealedAt, act, event, outcome, actor, onBehalfOf, subject, personTypes, network, payload (JSON text), whose (person by path), approval, corrects, salts (hex by slot)} -> {body, hash}"},
    }, rows, ["payload is JSON text so that {\"0\": x} and [x], and {} and [], stay apart in every loader."])


# ----------------------------------------------------------- audit/personal

def personal_suite():
    rows = []

    def add(slug, title, slot, value, salt_hex, notes=None):
        rows.append(case(len(rows) + 1, slug, title, "digest", {"slot": slot, "value": value, "salt": salt_hex},
                         digest(salt_hex, slot, canon(json.loads(value))), ["personal"], notes))

    add("actor", "the person behind the actor", "actor", '{"id":"7","name":"Ada Example","type":"user"}', salt(1))
    add("on-behalf-of", "the same person behind onBehalfOf has another digest", "onBehalfOf", '{"id":"7","name":"Ada Example","type":"user"}', salt(1))
    add("subject", "a person as the subject", "subject", '{"id":"9","type":"user"}', salt(1))
    add("ip", "an IPv4 address", "ip", '"203.0.113.7"', salt(1))
    add("ip-other-salt", "the same address under another salt", "ip", '"203.0.113.7"', salt(2), "Equal values must not have equal digests.")
    add("ip-in-user-agent", "the same address moved to the user agent slot", "userAgent", '"203.0.113.7"', salt(1),
        "The slot is part of the message, so a value cannot be moved.")
    add("ipv6", "an IPv6 address", "ip", '"2001:db8::1"', salt(1))
    add("payload", "a payload value, by its path", "payload:customer.email", '"ada@example.com"', salt(1))
    add("payload-object", "a payload object is digested as canonical JSON", "payload:address", '{"town":"Example","line":["1 Test Street"]}', salt(1))
    add("non-latin", "text outside Latin is UTF-8, not escaped", "payload:name", json.dumps("\u1019\u103c\u1014\u103a"), salt(1))
    digests = [r["expected"] for r in rows]
    assert len(set(digests)) == len(digests)
    return write("personal", "The salted digest that stands for a personal value", {
        "summary": "digest = HMAC-SHA256(key = the 32 salt bytes, message = slot + LF + canonical JSON of the value), lowercase hex. Slots: actor, onBehalfOf, subject, ip, userAgent, payload:<path>, and named:<path> for a payload value with a named owner, whose value is {person: {id, type}, value}. In a path, keys are joined with dots; a dot or a backslash inside a key is preceded by a backslash.",
        "functions": {"digest": "{slot, value (JSON text), salt (hex)} -> hex"},
    }, rows, ["Every digest in this table is different on purpose."])


# ------------------------------------------------------------- audit/redact

def redact_suite():
    rows = []

    def add(slug, title, payload, expected_payload, redacted=(), personal=None, not_secret=(), tags=(), notes=None):
        text = payload if isinstance(payload, str) else json.dumps(payload)
        expected = {"payload": expected_payload if isinstance(expected_payload, str) else canon(expected_payload),
                    "redacted": list(redacted), "personal": personal or {}}
        rows.append(case(len(rows) + 1, slug, title, "redact", {"payload": text, "notSecret": list(not_secret)}, expected, tags or ["key"], notes))

    words = {
        "password": ("password", "user_password", "Password-Hash", "PASSWORD"),
        "passwd": ("passwd", "db_passwd", "Passwd", "PASSWD"),
        "passphrase": ("keyPassphrase", "key_passphrase", "key-passphrase", "PASSPHRASE"),
        "secret": ("clientSecret", "webhook_secret", "client-secret", "SECRET"),
        "token": ("accessToken", "remember_token", "Access-Token", "ID_TOKEN"),
        "apikey": ("apiKey", "api_key", "X-Api-Key", "APIKEY"),
        "authorization": ("authorizationHeader", "proxy_authorization", "Proxy-Authorization", "AUTHORIZATION"),
        "cookie": ("sessionCookie", "set_cookie", "Set-Cookie", "COOKIE"),
        "credential": ("credentialData", "aws_credentials", "aws-credential", "CREDENTIALS"),
        "privatekey": ("privateKey", "private_key", "private-key", "PRIVATE_KEY"),
        "signingkey": ("signingKey", "signing_key", "signing-key", "SIGNINGKEY"),
        "sessionid": ("sessionId", "session_id", "session-id", "SESSIONID"),
        "otp": ("otpCode", "sms_otp", "sms-otp", "OTP"),
        "recoverycode": ("recoveryCodes", "recovery_code", "recovery-code", "RECOVERYCODE"),
        "cvv": ("cardCvv", "card_cvv", "card-cvv", "CVV"),
        "cardnumber": ("cardNumber", "card_number", "card-number", "CARDNUMBER"),
        "cvc": ("cardCvc", "card_cvc", "card-cvc", "CVC"),
        "pwd": ("userPwd", "db_pwd", "db-pwd", "PWD"),
        "accesskey": ("accessKey", "aws_access_key_id", "access-keys", "ACCESSKEY"),
        "encryptionkey": ("encryptionKey", "encryption_key", "encryption-keys", "ENCRYPTIONKEY"),
        "passcode": ("passcode", "door_passcode", "door-passcode", "PASSCODES"),
    }
    for word, keys in words.items():
        add(f"key-{word}", f"{word}: camel, snake, kebab and upper case", {k: "x" for k in keys}, {k: "[redacted]" for k in keys}, sorted(keys))
    add("nested", "inside objects and lists", {"a": {"b": [{"token": "x", "ok": 1}]}}, {"a": {"b": [{"token": "[redacted]", "ok": 1}]}}, ["a.b.0.token"])
    add("whole-subtree", "a redacted key hides everything under it, and null", {"credentials": {"user": "u", "deep": [1]}, "otp": None},
        {"credentials": "[redacted]", "otp": "[redacted]"}, ["credentials", "otp"])
    add("path-escape", "a dot inside a key is escaped in the path", {"a.b": {"token": 1}}, {"a.b": {"token": "[redacted]"}}, ["a\\.b.token"])
    add("wide-match", "token_count is redacted by default", {"token_count": 5}, {"token_count": "[redacted]"}, ["token_count"])
    add("not-secret", "unless the app lists it, in any spelling", {"tokenCount": 5, "access_token": "x"},
        {"tokenCount": 5, "access_token": "[redacted]"}, ["access_token"], not_secret=["token_count"])
    add("not-secret-value", "a listed key is still checked by value", {"token_count": "whsec_abc"}, {"token_count": "[redacted]"}, ["token_count"],
        not_secret=["token_count"], tags=["value"])
    shapes = {
        "whsec": "whsec_abc", "sk-live": "x sk_live_abc", "sk-test": "sk_test_abc", "rk-live": "rk_live_abc", "ghp": "ghp_abc",
        "github-pat": "github_pat_abc", "xoxb": "xoxb-1", "xoxp": "xoxp-1", "pem": "-----BEGIN RSA PRIVATE KEY-----\nMII",
        "bearer": "Authorization: Bearer abc.def", "jwt": "see eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here",
    }
    for slug, value in shapes.items():
        add(f"value-{slug}", "a known secret shape under a harmless key", {"note": value}, {"note": "[redacted]"}, ["note"], tags=["value"])
    add("secret-key-name", "a secret used as a key is not kept either", {"ghp_abc": 1}, {"[redacted]": "[redacted]"}, ["[redacted]"], tags=["value"])
    add("free-text-limit", "a secret inside ordinary text IS KEPT: the documented limit", {"note": "my password is hunter2"},
        {"note": "my password is hunter2"}, tags=["limit"], notes="Redaction works by key name and known value shapes only.")
    add("personal", "personal keys leave a marker and come out as values", {"name": "Ada", "billingAddress": {"town": "Example"}, "filename": "a.pdf", "email": None},
        {"name": "[personal]", "billingAddress": "[personal]", "filename": "a.pdf", "email": None},
        personal={"billingAddress": '{"town":"Example"}', "name": '"Ada"'}, tags=["personal"])
    plural = ["emails", "phones", "Addresses", "names", "ips", "customer_name", "contactName", "client_ip", "remoteIp", "nick-names"]
    add("personal-variants", "plurals, and the usual names for a person or an address", {k: ["x"] for k in plural}, {k: "[personal]" for k in plural},
        personal={k: '["x"]' for k in sorted(plural)}, tags=["personal"])
    near = {"zip": "x", "tooltip": "x", "filenames": "x", "membership": "x", "eventName": "x"}
    add("personal-near-misses", "keys that only look like them are left alone", near, near, tags=["personal"])
    add("personal-redacted-inside", "a secret inside a personal value is redacted before it is taken out", {"address": {"token": "x", "town": "Example"}},
        {"address": "[personal]"}, ["address.token"], personal={"address": '{"token":"[redacted]","town":"Example"}'}, tags=["personal"])
    add("too-long-string", "one string over the limit replaces the payload", {"note": "a" * 2049}, '"[too large: string of 2049 bytes, limit 2048 characters]"', tags=["limit"])
    add("longest-string", "2,048 characters fit, whatever their bytes", {"note": "\u00e9" * 2048}, {"note": "\u00e9" * 2048}, tags=["limit"])
    deep = "x"
    for _ in range(9):
        deep = {"a": deep}
    add("too-deep", "nine levels", deep, '"[too large: more than 8 levels]"', tags=["limit"])
    add("deepest", "eight levels fit", deep["a"], deep["a"], tags=["limit"])
    add("too-many-keys", "101 keys, list items included", {"l": list(range(100))}, '"[too large: more than 100 keys]"', tags=["limit"])
    big = {f"k{i}": "a" * 2000 for i in range(5)}
    add("too-many-bytes", "over 8,192 bytes in all", big, f'"[too large: payload of {len(canon(big))} bytes, limit 8192 bytes]"', tags=["limit"])
    add("secret-does-not-count", "a long secret is redacted, so it is not too large", {"token": "a" * 9000}, {"token": "[redacted]"}, ["token"], tags=["limit"])
    return write("redact", "Redaction, personal keys and size limits", {
        "summary": "Order: normalise, redact, measure, take personal values out. A key is compared in lower case with everything but a-z and 0-9 removed, and is secret if it CONTAINS a listed word. A string that contains a known secret shape is replaced whole, under any key. Default limits: 8192 bytes, 8 levels, 100 members in total, 2048 characters in one string.",
        "functions": {"redact": "{payload (JSON text), notSecret} -> {payload (canonical JSON text), redacted (sorted paths), personal (canonical JSON text by path)}"},
    }, rows, ["Invalid UTF-8 cannot be written in JSON, so it is tested natively."])


# ------------------------------------------------------------- audit/verify

class World:
    """The stored rows of a small log, built from the contract alone."""

    def __init__(self):
        self.chains, self.entries, self.personal, self.count = [], [], [], 0

    def chain(self, name):
        for row in self.chains:
            if row["chain"] == name:
                return row
        row = {"chain": name, "last_seq": 0, "last_hash": GENESIS, "mac": head_mac(name, 0, GENESIS), "pruned_seq": 0}
        self.chains.append(row)
        if name != "platform":
            self.add("platform", "audit_log.chain_opened", act="maintenance", payload={"chain": name})
        return row

    def add(self, chain, event, act="action", payload=None, actor=None, ip=None, email=None, named=None, corrects=None, over=None):
        head = self.chain(chain)
        self.count += 1
        seq = head["last_seq"] + 1
        entry_id = format(self.count, "032x")
        owner = ("user", actor) if actor else (None, None)
        body = {
            "act": act, "actor": {"digest": None, "id": "fancy-audit-log", "kind": "system"}, "approval": None,
            "at": f"2026-12-24T10:00:{self.count:02d}.000000Z", "chain": chain, "corrects": corrects, "event": event, "id": entry_id,
            "network": {"ip": {"digest": None, "state": "none"}, "userAgent": {"digest": None, "state": "none"}},
            "onBehalfOf": None, "outcome": "succeeded", "payload": payload or {}, "payloadPersonal": None, "purpose": "fancy-audit-log",
            "redacted": [], "sealedAt": f"2026-12-24T10:00:{self.count:02d}.500000Z", "seq": seq, "subject": None, "v": 1,
        }

        def keep(slot, value, owner=owner):
            s = salt(self.count)
            self.personal.append({"chain": chain, "seq": seq, "entry_id": entry_id, "slot": slot, "value": canon(value), "salt": s,
                                  "person_type": owner[0], "person_id": owner[1], "erased_by": None})
            return digest(s, slot, canon(value))

        if actor:
            body["actor"] = {"digest": keep("actor", {"id": actor, "name": None, "type": "user"}), "id": None, "kind": "person"}
        if ip:
            body["network"]["ip"] = {"digest": keep("ip", ip), "state": "recorded"}
        if email:
            body["payload"] = {**body["payload"], "email": "[personal]"}
            body["payloadPersonal"] = {"email": keep("payload:email", email)}
        if named:
            person, value = named
            body["payload"] = {**body["payload"], "note": "[personal]"}
            kept = {"person": {"id": person, "type": "user"}, "value": value}
            body["payloadPersonal"] = {**(body["payloadPersonal"] or {}), "note": {"digest": keep("named:note", kept, ("user", person)), "named": True}}
        body.update(over or {})
        text = canon(body)
        row = {
            "chain": chain, "seq": seq, "id": entry_id, "act": body["act"], "event": body["event"], "outcome": body["outcome"],
            "at": body["at"], "sealed_at": body["sealedAt"], "actor_kind": body["actor"]["kind"], "actor_id": body["actor"]["id"],
            "subject_type": None, "subject_id": None, "corrects": corrects, "body": text,
            "prev_hash": head["last_hash"], "hash": sha(head["last_hash"], text),
        }
        row["mac"] = entry_mac(chain, seq, row["hash"])
        self.entries.append(row)
        self.head(chain, seq, row["hash"])
        return row

    def head(self, chain, seq, value, key=APP_KEY):
        row = next(r for r in self.chains if r["chain"] == chain)
        row.update(last_seq=seq, last_hash=value, mac=head_mac(chain, seq, value, row["pruned_seq"], key))

    def rows(self, chain):
        return [r for r in self.entries if r["chain"] == chain]

    def erase(self, chain, person, covers=None, act="maintenance", pseudonym="cc" * 32):
        gone = [p for p in self.personal if p["chain"] == chain and p["person_id"] == person]
        seqs = {}
        for p in gone:
            seqs.setdefault("payload" if p["slot"].startswith("payload:") else p["slot"], set()).add(p["seq"])
        ranges = covers if covers is not None else {k: spans(v) for k, v in seqs.items()}
        coming = format(self.count + 1, "032x")
        filed = None if pseudonym is None else hashlib.sha256((coming + "\n" + pseudonym).encode("utf-8")).hexdigest()
        entry = self.add(chain, "audit_log.personal_erased", act=act, payload={"filedUnder": filed, "request": None, "seqs": ranges, "values": len(gone)})
        assert entry["id"] == coming
        for p in gone:
            p.update(value=None, salt=None, person_type="erased", person_id=pseudonym, erased_by=entry["id"])

    def prune(self, chain, up_to):
        head = next(r for r in self.chains if r["chain"] == chain)
        last = next(r for r in self.rows(chain) if r["seq"] == up_to)
        self.add(chain, "audit_log.pruned", act="maintenance", payload={
            "count": up_to - head["pruned_seq"], "lastHash": last["hash"], "policy": {"before": "2026-12-25T00:00:00.000000Z", "days": 30}, "upTo": up_to})
        self.entries = [r for r in self.entries if r["chain"] != chain or r["seq"] > up_to]
        self.personal = [p for p in self.personal if p["chain"] != chain or p["seq"] > up_to]
        head["pruned_seq"] = up_to
        self.head(chain, head["last_seq"], head["last_hash"])


def spans(seqs):
    out, run = [], []
    for n in sorted(seqs) + [None]:
        if run and n != run[-1] + 1 if n is not None else run:
            out.append(str(run[0]) if len(run) == 1 else f"{run[0]}-{run[-1]}")
            run = []
        if n is not None:
            run.append(n)
    return ",".join(out)


def small():
    w = World()
    w.add("t:42", "invoice.created", actor="7", ip="203.0.113.7", payload={"n": 1})
    w.add("t:42", "invoice.sent", actor="7", ip="203.0.113.7", email="ada@example.com")
    w.add("t:42", "invoice.viewed", actor="9", ip="203.0.113.9")
    w.add("t:42", "invoice.paid", actor="7", ip="203.0.113.7")
    return w


def verify_suite():
    rows = []

    def add(slug, title, world, tenant, platform=None, tags=("problem",), notes=None, extra=()):
        """`tenant` and `platform`: (checked, problem, seq); platform defaults to intact."""
        platform = platform or (len(world.rows("platform")), None, None)
        expected = [{"chain": c, "ok": p is None, "checked": n, "problem": p, "seq": s}
                    for c, (n, p, s) in sorted([("platform", platform), ("t:42", tenant), *extra])]
        rows.append(case(len(rows) + 1, slug, title, "verify", {"key": APP_KEY.hex(), "chains": copy.deepcopy(world.chains),
                    "entries": copy.deepcopy(world.entries), "personal": copy.deepcopy(world.personal)}, expected, tags, notes))

    w = small()
    add("intact", "an intact log", w, (4, None, None), tags=("control",))

    w = small()
    del w.entries[[r["seq"] == 2 and r["chain"] == "t:42" for r in w.entries].index(True)]
    add("sequence-gap", "an entry removed from the middle", w, (1, "sequence_gap", 3))

    w = small()
    w.entries = [r for r in w.entries if r["chain"] != "t:42" or r["seq"] > 1]
    add("start-cut", "the first entry removed with no pruning entry", w, (0, "sequence_gap", 2))

    w = small()
    w.rows("t:42")[2]["prev_hash"] = "ee" * 32
    add("broken-link", "a link that names another hash", w, (2, "broken_link", 3))

    w = small()
    r = w.rows("t:42")[1]
    r["body"] = r["body"].replace("invoice.sent", "invoice.lost")
    add("hash-mismatch", "a body edited in place", w, (1, "hash_mismatch", 2))

    w = small()
    r = w.rows("t:42")[1]
    r["body"] = r["body"].replace('{"act"', '{ "act"')
    add("hash-mismatch-space", "the same JSON with one more space is not the same evidence", w, (1, "hash_mismatch", 2))

    for number, (column, value) in enumerate((("event", "invoice.lost"), ("at", "2020-01-01T00:00:00.000000Z"), ("outcome", "refused"),
                                              ("actor_kind", "unknown"), ("subject_id", "5"), ("id", "f" * 32), ("corrects", "f" * 32))):
        w = small()
        w.rows("t:42")[1][column] = value
        add(f"column-{column.replace('_', '-')}", f"the {column} column no longer says what the body says", w, (1, "column_mismatch", 2))

    w = small()
    w.personal = [p for p in w.personal if not (p["seq"] == 2 and p["slot"] == "ip")]
    add("personal-row-gone", "a personal row deleted", w, (1, "personal_missing", 2))

    w = small()
    next(p for p in w.personal if p["seq"] == 2 and p["slot"] == "ip").update(value=None, salt=None)
    add("personal-cleared", "a personal value cleared with no erasure entry", w, (1, "personal_missing", 2))

    w = small()
    next(p for p in w.personal if p["seq"] == 2 and p["slot"] == "ip")["value"] = '"203.0.113.8"'
    add("personal-changed", "a personal value changed", w, (1, "personal_mismatch", 2))

    w = small()
    a, b = [p for p in w.personal if p["seq"] in (1, 3) and p["slot"] == "actor"]
    a["person_id"] = "9"
    add("personal-owner-changed", "a value filed under another person", w, (0, "personal_mismatch", 1))

    w = small()
    w.head("t:42", 3, w.rows("t:42")[2]["hash"], key=b"wrong")
    w.entries = [r for r in w.entries if r["chain"] != "t:42" or r["seq"] < 4]
    add("cut-end-forged-head", "the end cut off and the chain row changed to match, without the app key", w, (3, "head_mismatch", 3))

    w = small()
    w.entries = [r for r in w.entries if r["chain"] != "t:42" or r["seq"] < 4]
    add("cut-end", "the end cut off", w, (3, "head_mismatch", 4))

    w = small()
    w.head("t:42", 3, w.rows("t:42")[2]["hash"])
    add("extra-end", "an entry after the recorded end", w, (3, "head_mismatch", 4))

    w = small()
    previous = GENESIS
    for r in w.rows("t:42"):
        if r["seq"] == 2:
            r["body"] = r["body"].replace("invoice.sent", "invoice.lost")
            r["event"] = "invoice.lost"
        r["prev_hash"] = previous
        previous = r["hash"] = sha(previous, r["body"])
    w.head("t:42", 4, previous, key=b"wrong")
    add("rehashed", "every hash recomputed after an edit, without the app key: from the first rewritten entry on, the keyed checks fail as well", w, (1, "head_mismatch", 4))

    w = small()
    w.chains = [c for c in w.chains if c["chain"] != "t:42"]
    w.entries = [r for r in w.entries if r["chain"] != "t:42"]
    add("chain-missing", "a whole chain deleted: its opening is still on the platform chain", w, (0, "chain_missing", None))

    w = small()
    w.add("platform", "audit_log.chain_opened", act="maintenance", payload={"chain": "t:42"})
    add("chain-replaced", "a chain opened twice was deleted and started again", w, (4, "chain_missing", None))

    w = small()
    w.chains = [c for c in w.chains if c["chain"] != "platform"]
    w.entries = [r for r in w.entries if r["chain"] != "platform"]
    add("platform-missing", "the platform chain itself deleted: nothing says any more that this chain was ever opened", w, (4, "opening_missing", None), (0, "chain_missing", None))

    w = small()
    w.add("t:42", "invoice.later", over={"v": 2})
    add("unknown-version", "an entry of a version this verifier does not know", w, (4, "unknown_version", 5))

    w = small()
    w.add("t:42", "invoice.later", over={"purpose": "signing"})
    add("other-purpose", "a body written for another purpose", w, (4, "unknown_version", 5))

    w = small()
    w.erase("t:42", "7")
    add("erased", "a person erased, with the entry that says so", w, (5, None, None), tags=("erasure",))

    w = small()
    w.erase("t:42", "7", covers={"actor": "1-2,4", "ip": "1-2", "payload": "2"})
    add("erased-too-much", "an erasure entry that covers fewer values than were cleared", w, (3, "personal_missing", 4), tags=("erasure", "hostile"))

    w = small()
    w.erase("t:42", "7")
    stray = next(p for p in w.personal if p["seq"] == 3 and p["slot"] == "ip")
    stray.update(value=None, salt=None, person_type="erased", person_id="cc" * 32, erased_by=w.rows("t:42")[-1]["id"])
    add("erased-stray", "another person's value cleared and blamed on a real erasure", w, (2, "personal_missing", 3), tags=("erasure", "hostile"))

    w = small()
    w.erase("t:42", "7", pseudonym=None)
    add("erased-no-pseudonym", "a person erased with nothing kept to file them under", w, (5, None, None), tags=("erasure",))

    for slug, change in (("pseudonym", {"person_id": "somebody"}), ("type", {"person_type": "user"}), ("salt", {"salt": salt(9)}), ("entry", {"entry_id": "f" * 32})):
        w = small()
        w.erase("t:42", "7")
        next(p for p in w.personal if p["seq"] == 1 and p["slot"] == "ip").update(change)
        add(f"erased-{slug}-changed", "an erased row that no longer says what its erasure says", w, (0, "personal_mismatch", 1), tags=("erasure", "hostile"))

    w = small()
    w.erase("t:42", "7", act="action")
    add("erased-by-an-action", "an entry with the right event name that the log did not write about itself", w, (0, "personal_missing", 1), tags=("erasure", "hostile"))

    w = small()
    early = w.add("t:42", "audit_log.personal_erased", act="maintenance", payload={
        "filedUnder": hashlib.sha256((format(w.count + 1, "032x") + "\n" + "cc" * 32).encode()).hexdigest(), "request": None, "seqs": {"ip": "6"}, "values": 1})
    w.add("t:42", "invoice.later", actor="7", ip="203.0.113.7")
    next(p for p in w.personal if p["seq"] == 6 and p["slot"] == "ip").update(value=None, salt=None, person_type="erased", person_id="cc" * 32, erased_by=early["id"])
    add("erased-before", "an erasure entry cannot cover an entry that came after it", w, (5, "personal_missing", 6), tags=("erasure", "hostile"))

    w = small()
    before = copy.deepcopy(w.personal)
    w.erase("t:42", "7")
    w.personal = before
    add("erasure-undone", "every personal row put back as it was before the erasure", w, (0, "erasure_undone", 1), tags=("erasure", "hostile"))

    w = small()
    old = copy.deepcopy(next(p for p in w.personal if p["seq"] == 2 and p["slot"] == "payload:email"))
    w.erase("t:42", "7")
    w.personal = [old if p["seq"] == 2 and p["slot"] == "payload:email" else p for p in w.personal]
    add("erasure-undone-one-value", "one erased value put back", w, (1, "erasure_undone", 2), tags=("erasure", "hostile"))

    w = small()
    w.add("t:42", "invoice.sent", actor="7", email="ada@example.com", named=("8", "for Bob"))
    w.erase("t:42", "8")
    add("named-erased", "the person a value was said to be about is erased; the other values of that entry stay", w, (6, None, None), tags=("erasure",))
    w.erase("t:42", "7")
    add("named-and-actor-erased", "then the actor as well", w, (7, None, None), tags=("erasure",))

    w = small()
    w.add("t:42", "invoice.sent", actor="7", named=("8", "for Bob"))
    next(p for p in w.personal if p["slot"] == "named:note")["person_id"] = "7"
    add("named-refiled", "a named value filed under somebody else", w, (4, "personal_mismatch", 5), tags=("hostile",))

    w = small()
    w.rows("t:42")[1]["mac"] = "0" * 64
    add("entry-mac-changed", "the keyed check of one entry spoiled: the chain itself is good", w, (1, "not_verifiable", 2), tags=("key",))

    w = small()
    r = w.rows("t:42")[0]
    r["mac"] = entry_mac("t:42", 1, r["hash"], key=b"a key that is no longer listed..")
    add("entry-key-not-listed", "an entry sealed under a key that is not listed any more", w, (0, "not_verifiable", 1), tags=("key",))

    w = small()
    w.rows("t:42")[0]["mac"] = "0" * 64
    w.rows("t:42")[2]["event"] = "invoice.lost"
    add("entry-mac-hides-nothing", "a keyed check that fails does not hide a changed entry after it", w, (0, "column_mismatch", 3), tags=("key", "hostile"))

    w = small()
    w.entries.append({**copy.deepcopy(w.rows("t:42")[0]), "seq": 0, "id": "f" * 32})
    add("before-the-first", "an entry numbered 0, before the first", w, (0, "sequence_gap", 0), tags=("hostile",))

    w = small()
    w.personal.append(dict(next(p for p in w.personal if p["seq"] == 2 and p["slot"] == "ip")))
    add("personal-twice", "two rows for one value", w, (1, "personal_mismatch", 2), tags=("hostile",))

    w = small()
    w.personal.append({**next(p for p in w.personal if p["seq"] == 2 and p["slot"] == "ip"), "seq": 99})
    add("personal-stray", "a personal row of an entry that is not there", w, (4, "personal_mismatch", 99), tags=("hostile",))

    w = small()
    w.prune("t:42", 2)
    add("pruned-once", "the oldest two entries pruned", w, (3, None, None), tags=("prune",))

    w = small()
    w.prune("t:42", 2)
    w.prune("t:42", 3)
    add("pruned-twice", "pruned twice: the newest pruning entry counts", w, (3, None, None), tags=("prune",))

    w = small()
    w.prune("t:42", 4)
    add("pruned-all", "everything pruned still leaves the pruning entry", w, (1, None, None), tags=("prune",))

    w = small()
    w.prune("t:42", 2)
    w.entries = [r for r in w.entries if r["chain"] != "t:42" or r["seq"] != 3]
    add("prune-too-much", "more removed than the pruning entry says", w, (0, "prune_mismatch", 4), tags=("prune",))

    w = small()
    kept = copy.deepcopy(w.rows("t:42")[1])
    w.prune("t:42", 2)
    w.entries.insert(0, kept)
    add("prune-too-little", "an entry the pruning entry says is gone", w, (0, "prune_mismatch", 2), tags=("prune",))

    w = small()
    w.prune("t:42", 2)
    next(c for c in w.chains if c["chain"] == "t:42")["pruned_seq"] = 1
    add("prune-column", "the chain row says another pruning point", w, (0, "prune_mismatch", 3), tags=("prune",))

    w = small()
    w.add("t:42", "invoice.paid", act="correction", corrects=w.rows("t:42")[3]["id"], payload={"n": 2})
    add("corrected", "a correction is one more entry", w, (5, None, None), tags=("correction",))

    w = small()
    w.add("t:42", "invoice.created", act="correction", corrects=w.rows("t:42")[0]["id"], payload={"n": 2})
    w.prune("t:42", 2)
    add("corrected-then-pruned", "the original pruned, its correction kept", w, (4, None, None), tags=("correction", "prune"))

    w = small()
    w.add("platform", "audit_log.chain_opened", act="maintenance", payload={"chain": "t:42"})
    w.rows("t:42")[1]["mac"] = "0" * 64
    add("chain-replaced-and-mac", "a chain that was started again, with a spoiled keyed check on top", w, (1, "chain_missing", None), tags=("hostile", "order"))

    w = small()
    w.chains = [c for c in w.chains if c["chain"] != "platform"]
    w.entries = [r for r in w.entries if r["chain"] != "platform"]
    w.rows("t:42")[0]["mac"] = "0" * 64
    add("platform-missing-and-mac", "the platform chain deleted, with a spoiled keyed check on top", w, (0, "opening_missing", None), (0, "chain_missing", None), tags=("hostile", "order"))

    w = small()
    before = copy.deepcopy(w.personal)
    w.erase("t:42", "7")
    w.personal = before
    w.rows("t:42")[2]["event"] = "invoice.lost"
    add("undone-then-changed", "erased values that are back do not hide a changed entry after them", w, (0, "column_mismatch", 3), tags=("erasure", "hostile", "order"))

    w = small()
    w.add("t:42", "invoice.later", over={"v": 2})
    w.add("t:42", "invoice.last")
    w.rows("t:42")[5]["event"] = "invoice.lost"
    add("unknown-then-changed", "an entry of an unknown version does not hide a changed one after it", w, (4, "column_mismatch", 6), tags=("hostile", "order"))

    return write("verify", "Checking stored chains, and naming the worst problem in each", {
        "summary": "Every stored chain, plus every chain the platform chain says was opened, in byte order of its name. Per row: sequence_gap, broken_link, hash_mismatch (over the stored body text), unknown_version, column_mismatch, personal_missing, personal_mismatch. Then the end of the chain against the chain row: head_mismatch. mac = HMAC-SHA256(HMAC-SHA256(app key, 'fancy-audit-log.head'), chain + LF + seq + LF + hash + LF + pruned_seq). A chain other than platform must have been opened exactly once there: opening_missing when never, chain_missing when more than once. An entry has one personal row per digest and no other, and no personal row stands without its entry. A cleared row names a maintenance entry audit_log.personal_erased after its own entry whose seqs cover it, has no salt, has person_type 'erased', and sha256(id of that entry + LF + person_id) is that entry's filedUnder, which is null when person_id is null. A value that is there although such an entry covers it: erasure_undone. A row's mac is HMAC-SHA256(HMAC-SHA256(app key, 'fancy-audit-log.entry'), chain + LF + seq + LF + hash); a row whose mac is not: not_verifiable. unknown_version, erasure_undone and not_verifiable do not end the walk. Of all that is found, the verdict is the worst, in this order: chain_missing, opening_missing, any problem not named here (the first), unknown_version, erasure_undone, not_verifiable. checked counts the entries before the first problem of any kind in the walk. A chain starts after the newest audit_log.pruned entry's upTo and lastHash, else at 1.",
        "functions": {"verify": "{key (hex app key), chains, entries, personal} -> [{chain, ok, checked, problem, seq}]"},
    }, rows, ["checked counts the rows that passed before the problem."])


def main():
    files = {}
    for suite in (body_suite, personal_suite, redact_suite, verify_suite):
        files.update(suite())
    check = "--check" in sys.argv
    stale = []
    for path, text in files.items():
        if check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                stale.append(str(path))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
    if stale:
        print("These files differ from what generate.py writes:", *stale, sep="\n  ")
        return 1
    print(f"{len(files)} files {'checked' if check else 'written'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
