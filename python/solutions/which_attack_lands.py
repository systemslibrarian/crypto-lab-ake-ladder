def predict(scenario) -> list[str]:
    answers = []
    for case in scenario.info()["cases"]:
        signed, encrypted, attack = case["signed"], case["encrypted"], case["attack"]
        accepted = True

        # Check 1, the signature. R can sign the new values itself. Q signed only the old ones.
        if "sign_as_R" not in attack:
            if "r" in signed and "replay" in attack:
                accepted = False
            if "c" in signed and ("new_c" in attack or "flip_idQ" in attack):
                accepted = False
            if "idP" in signed and "show_R_to_Q" in attack:
                accepted = False

        # Check 2, the tag. Only AES-GCM has one.
        if "flip_idQ" in attack and case["cipher"] == "AES-GCM":
            accepted = False

        # Check 3, what stands next to k inside c. In a new c the attacker wrote what P expects.
        if "new_c" not in attack:
            name_inside = "R" if "flip_idQ" in attack else "Q"
            name_shown = "R" if "sign_as_R" in attack else "Q"
            if "idQ" in encrypted and name_inside != name_shown:
                accepted = False
            if "r" in encrypted and "replay" in attack:
                accepted = False

        # Only a new c holds another key. All other tricks change names or times, but not the key.
        if not accepted:
            answers.append("rejected")
        elif "new_c" in attack:
            answers.append("different keys")
        else:
            answers.append("same key")
    return answers
