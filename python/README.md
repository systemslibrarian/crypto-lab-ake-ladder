# AKE Ladder Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ake-ladder/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_attack_lands.py` and read it. It prints the eight protocols and the attacks.
2. Run it. It says that P rejects every reply, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_attack_lands.py
   ```

3. Go through the checks of P one by one, so that your program names the right ending of every attack.

On Windows, type `py` instead of `python3`.

## The exercise

This is the protocol of the lab, called AKE1:

- P sends a fresh random number r and its certificate.
- Q makes a new key k. It answers with c, which is encrypted for P, with a signature, and with its own
  certificate.
- P checks the certificate and the signature, decrypts c, and compares what stands next to k.

In every game, eight protocols lack one, two or three of their protections. On each of them the attacker
tries one attack. How does it end?

`scenario.info()` returns a dictionary with one entry, `cases`, a list of eight dictionaries:

| Name | Value |
| --- | --- |
| `signed` | the fields under the signature: some of `"r"`, `"c"` and `"idP"` (the name of P) |
| `encrypted` | what c holds: `["k", "idQ"]`, `["k"]` or `["k", "r"]`. `"idQ"` is the name of Q |
| `cipher` | `"AES-GCM"`, which has a tag, or `"AES-CTR"`, which has none |
| `attack` | the steps of the attacker, one or more of the list below |

The steps:

- `show_R_to_Q`: the attacker replaces P's certificate on its way to Q. The new one says R, but it holds the
  encryption key of P. So Q thinks that it answers R.
- `replay`: P has started a new session with a new r. The attacker gives it the reply that Q sent in the
  earlier session.
- `new_c`: the attacker throws c away and encrypts a key of its own for P. Next to the key it writes what P
  expects: the name Q, or the r of P's session.
- `flip_idQ`: the attacker changes the encrypted name inside c from Q to R, without knowing the key.
- `sign_as_R`: the attacker replaces Q's certificate and Q's signature with the certificate and a new
  signature of R. R signs what P will check.

R is a registered user with a genuine certificate, but it works for the attacker. P accepts any genuine
certificate and believes the name on it. The attacker never knows a secret key of P or Q.

P makes these checks and stops at the first one that fails:

1. The signature fits the fields in `signed`, as P has them: its own r, the c that arrived, the name P.
2. With AES-GCM, the tag fits c.
3. If c holds `idQ`, it is the name on the certificate. If c holds `r`, it is the r of P's session.

Define `predict(scenario)`. It must return a list of eight texts in the order of `cases`:

- `"rejected"`: P stops.
- `"same key"`: P accepts, and its key is the key that Q made for this reply.
- `"different keys"`: P accepts, and its key is another one.

You win a game when all eight answers are right. In every game each of the three texts is right at least
twice. Guessing wins about 1 game in 2,940. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacks run only after your answer is in. Your program may use
4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the stopped
game is not a win and not a loss.

## Two differences from the page

Python has no ristretto255, no Ed25519 and no AES of its own.

- The page uses ristretto255 for encryption and Ed25519 for signatures. This kit uses numbers modulo a prime
  with 768 bits for both. Its signatures are Schnorr signatures.
- The page seals with AES-GCM or AES-CTR. This kit makes a keystream with HMAC-SHA-256, and for "AES-GCM" it
  adds a tag, also made with HMAC-SHA-256.

The messages, the signed fields, the checks of P and the right answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: P, Q, the attacker and the checks.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
