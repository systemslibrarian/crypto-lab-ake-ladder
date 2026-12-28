"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

ATTACKS = json.loads((ROOT / "fixtures" / "attacks.json").read_text(encoding="utf-8"))["cases"]


class AkeLadderTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-attack-lands"
    SOLUTION = STARTER = "which_attack_lands.py"
    # This program thinks that a wrong name also means a wrong key.
    CONTROL = ('elif "new_c" in attack:', 'elif attack != ["replay"]:')
    WRONG_ITEMS = (True, 1, "Rejected", "", None, ["rejected"])

    def wrong(self, answer):
        return "rejected" if answer != "rejected" else "same key"

    def test_attacks_worked_out_by_hand_are_reproduced(self):
        people = oracle.People()
        cases, right = [one["case"] for one in ATTACKS], [one["answer"] for one in ATTACKS]
        for one in ATTACKS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(people, one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_has_every_ending(self):
        endings, lists = Counter(), set()
        for _ in range(1000):
            cases = oracle.draw_cases()
            for case in cases:
                self.assertEqual(case["signed"], [name for name in oracle.SIGNED if name in case["signed"]])
                self.assertIn(case["encrypted"], oracle.ENCRYPTED)
                missing = 3 - len(case["signed"]) + (case["encrypted"] != ["k", "idQ"]) + (case["cipher"] == "AES-CTR")
                self.assertIn(missing, (1, 2, 3))
                attack = case["attack"]
                self.assertEqual(attack, [step for step in oracle.STEPS if step in attack])
                self.assertTrue(attack)
                # A new c under the name of R would be an ordinary session with R and no attack.
                self.assertFalse("new_c" in attack and "sign_as_R" in attack)
                if "flip_idQ" in attack:
                    self.assertTrue("sign_as_R" in attack and "idQ" in case["encrypted"])
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            self.assertTrue(all(right.count(answer) >= 2 for answer in oracle.ANSWERS))
            endings.update(right)
            lists.add(right)
        # 8000 endings, 2667 of each on average. 2940 lists are possible, so 1000 draws give about 845.
        self.assertTrue(all(2450 < count < 2890 for count in endings.values()), endings)
        self.assertGreater(len(lists), 780)

    def test_the_paper_answer_and_the_real_checks_agree(self):
        for _ in range(12):
            people = oracle.People()
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(people, case).answer, oracle.read_case(case)[0], case)

    def test_the_full_protocol_stops_every_attack_of_the_game(self):
        people = oracle.People()
        for attack in {tuple(case["attack"]) for _ in range(60) for case in oracle.draw_cases()}:
            full = {"signed": oracle.SIGNED, "encrypted": ["k", "idQ"], "cipher": "AES-GCM", "attack": list(attack)}
            self.assertEqual(oracle.run_case(people, full).answer, "rejected", attack)
            self.assertEqual(oracle.read_case(full)[0], "rejected", attack)

    def test_signatures_and_sealed_texts_belong_to_their_keys(self):
        first, second = oracle.new_secret(), oracle.new_secret()
        public, other = pow(oracle.G, first, oracle.P), pow(oracle.G, second, oracle.P)
        self.assertEqual(pow(oracle.G, oracle.ORDER, oracle.P), 1)
        signature = oracle.sign(first, b"text")
        self.assertTrue(oracle.verify(public, b"text", signature))
        self.assertFalse(oracle.verify(other, b"text", signature))
        self.assertFalse(oracle.verify(public, b"another text", signature))
        text = bytes(range(80))
        for cipher in ("AES-GCM", "AES-CTR"):
            c = oracle.encrypt(public, cipher, text)
            self.assertEqual(oracle.decrypt(first, cipher, c), text)
            self.assertNotEqual(oracle.decrypt(second, cipher, c), text)
            changed = {**c, "body": bytes([c["body"][0] ^ 1]) + c["body"][1:]}
            self.assertEqual(oracle.decrypt(first, cipher, changed), None if cipher == "AES-GCM" else b"\x01" + text[1:])


if __name__ == "__main__":
    unittest.main()
