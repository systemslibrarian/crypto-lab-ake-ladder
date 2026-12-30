# AKE Ladder

## What It Is

Implements Boneh–Shoup v0.6 AKE1 over ristretto255, Ed25519, HKDF-SHA-256 and AES-GCM; each of six insecure variations has a scripted attack over real wire operations. Additional acts compute AKE2eg, AKE4eg and AKE5 key agreements and show forward-secrecy, identity-protection and honest-Q deniability intuitions. Not production crypto — a teaching demo. All material is generated in memory; this static site has no account, backend or key storage.

## Exhibits

1. Step the honest AKE1 certificate, signature, CCA encryption, identity check and channel binding. The display shows a short SHA-256 fingerprint of each binding. The verdict checks the full keys and bindings, and the educator view exposes selected wire fields used in the binding calculation.
2. Remove one of six protocol protections; compare both parties’ actual session-key fingerprints and partner identities, then restore the field and see the same attacker procedure rejected.
3. Record AKE1 and AKE2eg AES-GCM messages and leak a long-term key; contrast with a leak of ephemeral α.
4. Compare AKE2eg’s clear certificates with AKE4eg’s encrypted certificates; try a fake responder.
5. Check genuine and Q-fabricated AKE5 transcripts with the same group-key consistency equations.
6. Challenge: write a Python program that predicts how attacks on weakened versions of AKE1 end.

## Challenge: Which Attack Lands?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ake-ladder/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| eight weakened versions of AKE1 (what Q signs, what c holds and which cipher is used) and one attack on each, step by step | a list of eight texts: `"rejected"`, `"same key"` or `"different keys"` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then runs every exchange with the P, Q and certificate authority of this page, changes the messages in the network, and lets P check the reply.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It repeats the checks of P in order and then asks whose key is inside c. |
| The starter, which answers `"rejected"` for everything | none | In every game each of the three endings appears at least twice. |
| A program that expects different keys whenever the names differ | none | In every game P and Q share one key although a name is wrong. |
| The best guess without the facts | 1 in 2,940 | The answers are drawn first, and the 2,940 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. Exhibit 2 removes one protection at a time and runs the attack that fits. The game takes the same protections and steps apart and mixes them, so an attack may miss.

The rules of the game are in `src/challenge/which-attack-lands.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ake-ladder-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## When to Use It

Use this to study the exact mechanism and its failure boundary. Do not use the toy implementation, keys or protocols in a deployed security system.

## Live Demo

[Open AKE Ladder](https://systemslibrarian.github.io/crypto-lab-ake-ladder/) to drive the exhibits. The build uses Vite's `/crypto-lab-ake-ladder/` base for GitHub Pages.

## What Can Go Wrong

AKE1 authenticates its session but does not provide forward secrecy: a later leak of P’s decryption scalar reveals a recorded session key and the recorded application message. Omitting individual fields can instead expose the key, replay it, or cause identity misbinding.

## Real-World Usage

The CA and certificate encoding are a small teaching model. V6 uses an E_EG KEM with an AES-CTR DEM instead of the book’s trapdoor-function construction; the malleability is the taught point. AKE5’s demonstration is honest-Q intuition, not the formal simulator argument.

## How to Run Locally

```sh
npm ci
npm run dev
```

## Build & Verify

```sh
npm test
npm run build
npx playwright install chromium
npm run test:a11y
npm run test:mutations
```

The unit tests cover the six live variations and their restored failures, honest binding, primitive known answers, and AKE2eg/AKE4eg/AKE5 exchanges. No published AKE1–AKE5 end-to-end test vectors exist. The replayable mutation harness contains 17 concrete source patches (13 verdict paths and the original four definition regressions). Each run first passes its named baseline test, requires a non-empty diff, a successful build and changed JavaScript bundle hash, then requires the owning test to fail and restores the original hash. The Playwright suite contains 15 claims tests and two accessibility state drives (1280px and 320px). It scans reachable desktop and mobile states for WCAG 2.1 A/AA issues and independently rederives displayed claims. GitHub Actions runs unit tests, production build and browser gate before deploying; it also gates Dependabot pull requests, groups minor/patch npm updates and dispatches a deploy after an automated merge.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Performance

All runs are local to the browser. Work figures shown in the page are either actual counted operations or explicitly labelled mathematical estimates/extrapolations. Workers keep long searches cancellable where used. No speed number is a claim about a production deployment.

## Sources

- [Boneh–Shoup v0.6 chapter 21 and §12.4](https://toc.cryptobook.us/)
- [RFC 9496 ristretto255](https://www.rfc-editor.org/rfc/rfc9496)
- [RFC 8032 Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869)

## Deviations from the brief

- The mutation runner uses structured Playwright reports, rejects timeouts, browser/setup failures and retries, requires the exact owning assertion, and reruns the restored test. Retaining the former text-search runner would incorrectly count infrastructure failures as kills. This intentional exception to the runner freeze matches Hash Hunt's hardened runner.
- The brief leaves its McGrew–Viega GCM case explicitly UNVERIFIED. The pinned multi-block substitute is NIST's [AES-GCM examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf), GCM-AES256 Example 2 (512-bit plaintext, no AAD, 128-bit tag). The actual AES-GCM wrapper is tested with the published IV through a test-only RNG mock.
- A finite set of leaked-signing-key decryption probes cannot prove forward secrecy. The page says exactly what was tried; DH security and erasure supply the cryptographic argument (Boneh–Shoup §21.3). The adversary receives the actual disclosed key and public recording. A negative-control unit test deliberately encrypts under that key and confirms the probe catches the exposure.

## Audit repair evidence

Protocol runs are coordinated in `src/ake/`; individual `src/attack/` modules receive public wire copies, corrupt-user signing capability or an explicitly leaked key. They cannot import honest state. Honest P creates the V1 application record; honest Q supplies V3's partner and binding. The ephemeral-alpha experiment replays a signed u to a fresh honest Q, derives the adversary's key, sends an application record, and checks Q's actual acceptance. The AKE4 forgery replays an authentic earlier signature on fresh DH values, with a successful verification of the original as its positive control.

Expandable educator inspectors include session keys and full bytes for verification; those inspector values are not inputs to the adversary. Browser tests independently encode tuples and use Node crypto for hashes, HKDF, AES-GCM and Ed25519; their AKE5 reference reimplements the equations over the public ristretto primitive. AKE1 post-leak decryption is independently recomputed from the disclosed scalar.

`src/kat/vectors.json` was extracted from primary texts, not recalled values: RFC 9496 A.1 (16) and A.2 (29); RFC 8032 §7.1 TEST 1, TEST 2, TEST 1024; RFC 5869 A.1/A.2; NIST SP 800-38A F.5.1's four blocks; NIST AES-GCM AES256 Example 2. The file records SHA-256 digests of the downloaded source files. URLs: [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.txt), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.txt), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.txt), [SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf).

Counts: `npx vitest list --json` enumerates declarations in this Vitest version; `npm test` reports the executed cases after expanding the parameter rows. `npx playwright test --list` lists 32 browser tests: 15 claims tests, two accessibility state drives, two scans of the honest exchange and the 13 Challenge tests. `scripts/mutations.json` has 17 entries. No tests are skipped.

Mutation restoration hashes the JavaScript files listed by each fresh Vite build manifest. Unreferenced files left by browser artifact collection are excluded; baseline, mutant and restored builds still have to satisfy every assertion and hash check.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Authenticated key-exchange chapter.** Dan Boneh, Victor Shoup. A Graduate Course in Applied Cryptography. Version 0.6, January 2023, Chapter 21. [Author-hosted book](https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_6.pdf). The chapter named by the lab as its protocol construction source.
- **Authenticated key exchange and the STS protocol.** Whitfield Diffie, Paul C. van Oorschot, Michael J. Wiener. Authentication and authenticated key exchanges. Designs, Codes and Cryptography 2(2), 1992, pp. 107-125. [doi:10.1007/bf00124891](https://doi.org/10.1007/bf00124891). An early paper on authentication and authenticated key exchange, the problem every exhibit of this lab works on, and the source of the Station-to-Station (STS) protocol, which the lab's Boundaries and sources section lists as outside its scope.
- **Breaking and fixing Needham-Schroeder.** Gavin Lowe. Breaking and fixing the Needham-Schroeder public-key protocol using FDR. Tools and Algorithms for the Construction and Analysis of Systems (TACAS), 1996, pp. 147-166. [doi:10.1007/3-540-61042-1_43](https://doi.org/10.1007/3-540-61042-1_43). Uses the FDR checker to find an attack on the Needham-Schroeder public-key protocol and to check a repaired version, the break-then-restore pattern that Exhibit 2 follows for each removed field.
- **Unknown key-share attack.** Burton S. Kaliski. An unknown key-share attack on the MQV key agreement protocol. ACM Transactions on Information and System Security 4(3), 2001, pp. 275-288. [doi:10.1145/501978.501981](https://doi.org/10.1145/501978.501981). Shows an unknown key-share attack on basic MQV and draws two lessons that the ladder of Exhibit 2 repeats: a small change to a protocol can alter its security, and an analysis must consider interactions with all parties, such as the corrupt registered R of V3.
- **SIGn-and-MAc authenticated Diffie-Hellman (SIGMA).** Hugo Krawczyk. SIGMA: The 'SIGn-and-MAc' approach to authenticated Diffie-Hellman and its use in the IKE protocols. Advances in Cryptology (CRYPTO 2003), 2003, pp. 400-425. [doi:10.1007/978-3-540-45146-4_24](https://doi.org/10.1007/978-3-540-45146-4_24). Presents the SIGMA approach, which authenticates a Diffie-Hellman exchange by combining signatures with MACs, and its use in the IKE protocols: a deployed relative of the signed Diffie-Hellman exchanges AKE2eg and AKE4eg in Exhibits 3 and 4.
- **ristretto255 group.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). The prime-order group specification used by the key-agreement examples.
- **Ed25519 signatures.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The signature-function reference used for authenticated protocol messages.
- **HKDF derivation.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The KDF specification for the protocol key schedule.
- **GCM authenticated-encryption construction.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Specifies AES-GCM, used for authenticated encryption in the AKE1 teaching channel. The authenticated key-exchange protocol separately defines identities, transcript bindings and key derivation.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [Protocol Checker](https://systemslibrarian.github.io/crypto-lab-protocol-checker/)
- [Protocol Compose](https://systemslibrarian.github.io/crypto-lab-protocol-compose/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
