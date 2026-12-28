"""The AKE Ladder game: eight weakened protocols, one attack on each, and the question how it ends.

P and Q want a shared key. Every protocol lacks some of its protections, and an attacker in the
network does one or more things to the messages. Your job is to predict whether P rejects the reply,
or accepts it with the same key as Q, or accepts it with a different key.

This file is a separate Python version of the game on the page. The messages, the signed fields and the
checks of P are the same. The page uses ristretto255, Ed25519 and AES. The Python standard library has
none of them. This kit does the group arithmetic and the signatures (Schnorr) with numbers modulo a
prime of 768 bits, and it seals with HMAC-SHA-256: one part makes a keystream, another part makes a tag.
"""

import hashlib
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("which-attack-lands",)
CASES = 8
LEAST = 2  # every ending appears at least this often in a game
ANSWERS = ["rejected", "same key", "different keys"]
SIGNED = ["r", "c", "idP"]
ENCRYPTED = [["k", "idQ"], ["k"], ["k", "r"]]
STEPS = ["show_R_to_Q", "replay", "new_c", "flip_idQ", "sign_as_R"]


def _read(item, place):
    if not isinstance(item, str) or item not in ANSWERS:
        raise ValueError(f"Item {place} of your list is not one of the three texts. {RULES.shape}")
    return item


RULES = Rules("attack", '"rejected", "same key" or "different keys".', _read,
              lambda prediction, answer: prediction == answer,
              {"rejected": "that P rejects the reply", "same key": "that P accepts it with the same key as Q",
               "different keys": "that P accepts it with a different key than Q"}.get)


# ---------- A group, signatures and sealing ----------

# The 768-bit prime of RFC 2409, section 6.1. 4 generates the group of squares, which has (P - 1) / 2 members.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
ORDER, G = (P - 1) // 2, 4


def fields(label, *parts):
    """Join parts with their lengths in front, so that two different lists never give the same bytes."""
    parts = [part if isinstance(part, bytes) else str(part).encode() for part in (label, *parts)]
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)


def new_secret():
    return secrets.randbits(256) | 1


def sign(secret, message):
    nonce = secrets.randbelow(ORDER - 1) + 1
    commitment = pow(G, nonce, P)
    challenge = int.from_bytes(hashlib.sha256(fields("sig", commitment, pow(G, secret, P), message)).digest(), "big")
    return commitment, (nonce + challenge * secret) % ORDER


def verify(public, message, signature):
    commitment, answer = signature
    challenge = int.from_bytes(hashlib.sha256(fields("sig", commitment, public, message)).digest(), "big")
    return pow(G, answer, P) == commitment * pow(public, challenge, P) % P


def _stream(key, nonce, text):
    stream = b"".join(hmac.digest(key, b"stream" + nonce + bytes([block]), "sha256") for block in range(len(text) // 32 + 1))
    return bytes(a ^ b for a, b in zip(text, stream))


def encrypt(public, cipher, text):
    """For the owner of this public key. With "AES-GCM" there is a tag, with "AES-CTR" there is none."""
    once, nonce = new_secret(), secrets.token_bytes(12)
    key = hashlib.sha256(fields("kem", pow(G, once, P), pow(public, once, P))).digest()
    body = _stream(key, nonce, text)
    tag = hmac.digest(key, b"tag" + nonce + body, "sha256") if cipher == "AES-GCM" else b""
    return {"v": pow(G, once, P), "nonce": nonce, "body": body, "tag": tag}


def decrypt(secret, cipher, c):
    """Return the text, or None when there is a tag and it does not fit."""
    key = hashlib.sha256(fields("kem", c["v"], pow(c["v"], secret, P))).digest()
    if cipher == "AES-GCM" and not hmac.compare_digest(c["tag"], hmac.digest(key, b"tag" + c["nonce"] + c["body"], "sha256")):
        return None
    return _stream(key, c["nonce"], c["body"])


# ---------- The people and the protocol ----------

class People:
    """P and Q are honest. R is a registered user who works for the attacker."""

    def __init__(self):
        self.ca = new_secret()
        self.secret = {name: {"enc": new_secret(), "sig": new_secret()} for name in "PQR"}
        self.cert = {name: self.register(name, *(pow(G, self.secret[name][kind], P) for kind in ("enc", "sig"))) for name in "PQR"}
        # The CA does not ask R to prove that it owns the encryption key. R registers the key of P.
        self.r_with_key_of_p = self.register("R", self.cert["P"]["enc"], self.cert["R"]["sig"])

    def register(self, name, enc, sig):
        return {"name": name, "enc": enc, "sig": sig, "ca": sign(self.ca, fields("cert", name, enc, sig))}

    def genuine(self, cert):
        return verify(pow(G, self.ca, P), fields("cert", cert["name"], cert["enc"], cert["sig"]), cert["ca"])


def to_sign(case, r, c, id_p):
    """The bytes under the signature: only the fields that this protocol signs."""
    values = {"r": r, "c": fields("c", c["v"], c["nonce"], c["body"], c["tag"]), "idP": id_p}
    return fields("reply", *(values[name] for name in case["signed"]))


def inside_c(case, key, name, r):
    return key + {"k": b"", "idQ": name.encode(), "r": r}[case["encrypted"][-1]]


def q_answers(case, people, r, cert):
    """Q makes a new key and sends it to the person that the certificate names."""
    if not people.genuine(cert):
        raise RuntimeError("Q got a false certificate")
    key = secrets.token_bytes(32)
    c = encrypt(cert["enc"], case["cipher"], inside_c(case, key, "Q", r))
    return key, {"c": c, "cert": people.cert["Q"], "signature": sign(people.secret["Q"]["sig"], to_sign(case, r, c, cert["name"]))}


def p_checks(case, people, r, reply):
    """All checks of P. Return the key, or None and the reason."""
    cert, c = reply["cert"], reply["c"]
    if not people.genuine(cert):
        raise RuntimeError("P got a false certificate")
    if not verify(cert["sig"], to_sign(case, r, c, "P"), reply["signature"]):
        return None, "signature"
    text = decrypt(people.secret["P"]["enc"], case["cipher"], c)
    if text is None:
        return None, "tag"
    if case["encrypted"][-1] == "idQ" and text[32:] != cert["name"].encode():
        return None, "name"
    if case["encrypted"][-1] == "r" and text[32:] != r:
        return None, "nonce"
    return text[:32], ""


# ---------- Drawing the attacks ----------

def read_case(case):
    """Think a case through on paper: the right answer, and four careless ones.

    The careless ones: "a signature that fits is enough", "only Q can make a signature that P accepts",
    "when the names differ, the keys differ too", "encryption protects the name also without a tag".
    """
    signed, encrypted, attack = case["signed"], case["encrypted"], case["attack"]
    replay, new_c, flip, by_r = (step in attack for step in STEPS[1:])
    changed = {"r": replay, "c": new_c or flip, "idP": "show_R_to_Q" in attack}
    fits = not any(changed[name] for name in signed)  # what Q signed is what P has now
    landed = "different keys" if new_c else "same key"
    tag_ok = not flip or case["cipher"] == "AES-CTR"
    inside_ok = new_c or (encrypted[-1] == "k" or (encrypted[-1] == "idQ" and flip == by_r) or (encrypted[-1] == "r" and not replay))

    def ending(accepted, key=landed):
        return key if accepted else "rejected"

    names_differ = by_r or changed["idP"]
    return (ending((by_r or fits) and tag_ok and inside_ok),
            ending(by_r or fits),
            ending(fits and tag_ok and inside_ok),
            ending((by_r or fits) and tag_ok and inside_ok, "different keys" if names_differ else landed),
            ending((by_r or fits) and not flip and inside_ok))


def _random_case():
    some = secrets.randbelow
    while True:
        signed = [name for name in SIGNED if some(8) > 2]
        encrypted = list(ENCRYPTED[max(0, some(4) - 1)])
        cipher = "AES-CTR" if some(5) < 2 else "AES-GCM"
        missing = 3 - len(signed) + (encrypted[-1] != "idQ") + (cipher == "AES-CTR")
        if 1 <= missing <= 3:
            break
    kind = some(7)
    if kind < 2:
        steps = {"new_c"} | ({"replay"} if some(3) == 0 else set()) | ({"show_R_to_Q"} if some(3) == 0 else set())
    elif kind < 5:
        steps = {"sign_as_R"} | ({"replay"} if some(2) else set()) | ({"show_R_to_Q"} if some(4) == 0 else set())
        if encrypted[-1] == "idQ" and some(3):
            steps.add("flip_idQ")
    else:
        steps = [{"replay"}, {"show_R_to_Q"}, {"replay", "show_R_to_Q"}][some(3)]
    return {"signed": signed, "encrypted": encrypted, "cipher": cipher, "attack": [step for step in STEPS if step in steps]}


def draw_cases():
    """Draw the answers first, then attacks that have them and that catch all four careless rules."""
    while True:
        answers = [secrets.choice(ANSWERS) for _ in range(CASES)]
        if all(answers.count(answer) >= LEAST for answer in ANSWERS):
            break

    def case_with(answer):
        case = _random_case()
        while read_case(case)[0] != answer:
            case = _random_case()
        return case

    cases = [case_with(answer) for answer in answers]
    while True:
        right, *careless = zip(*map(read_case, cases))
        if right not in careless:
            return cases
        place = secrets.randbelow(CASES)  # replace one attack and look again
        cases[place] = case_with(answers[place])


# ---------- Running it ----------

def run_case(people, case):
    """Q answers once. The attacker changes the messages. Then P checks what it got."""
    attack, first_r = case["attack"], secrets.token_bytes(32)
    shown = people.r_with_key_of_p if "show_R_to_Q" in attack else people.cert["P"]
    q_key, reply = q_answers(case, people, first_r, shown)
    r = secrets.token_bytes(32) if "replay" in attack else first_r  # a new session of P
    if "new_c" in attack:
        own_key = secrets.token_bytes(32)
        reply = {**reply, "c": encrypt(people.cert["P"]["enc"], case["cipher"], inside_c(case, own_key, "Q", r))}
    if "flip_idQ" in attack:
        body = bytearray(reply["c"]["body"])
        body[32] ^= ord("Q") ^ ord("R")
        reply = {**reply, "c": {**reply["c"], "body": bytes(body)}}
    if "sign_as_R" in attack:
        reply = {**reply, "cert": people.cert["R"], "signature": sign(people.secret["R"]["sig"], to_sign(case, r, reply["c"], "P"))}
    p_key, reason = p_checks(case, people, r, reply)
    names = {"P": reply["cert"]["name"], "Q": shown["name"]}
    if p_key is None:
        return Outcome("rejected", explain_rejection(case, reason, names["P"]))
    if p_key != q_key:
        return Outcome("different keys", "P accepted the key that the attacker had put into c. Q has another key.")
    old = " It is the key of the earlier session." if "replay" in attack else ""
    return Outcome("same key", f"P accepted, and P and Q have the same key.{old} P thinks that it talks to {names['P']}, and Q thinks that it talks to {names['Q']}.")


def explain_rejection(case, reason, name):
    if reason == "signature":
        changed = {"r": "replay" in case["attack"], "c": {"new_c", "flip_idQ"} & set(case["attack"]), "idP": "show_R_to_Q" in case["attack"]}
        return f"P rejected the reply. Q had signed another {' and another '.join(field for field in case['signed'] if changed[field])}, so the signature did not fit."
    return "P rejected the reply. " + {
        "tag": "The tag of AES-GCM showed that c had been changed.",
        "name": f"The name inside c was Q, but the certificate said {name}.",
        "nonce": "The r inside c was the r of the earlier session.",
    }[reason]


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()

    def run():
        people = People()
        return [run_case(people, case) for case in cases]

    return Game(RULES, Round({"cases": cases}, [f"attack {number}" for number in range(1, len(cases) + 1)], run))
