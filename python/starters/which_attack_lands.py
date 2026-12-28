def predict(scenario) -> list[str]:
    info = scenario.info()
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print(number, "| signed:", case["signed"], "| encrypted:", case["encrypted"], "| cipher:", case["cipher"])
        print("   attack:", case["attack"])

        # TODO: go through the checks of P: the signature, the tag, and what stands next to k inside c.
        # If P accepts, is the key in c the key that Q made?
        answers.append("rejected")

    # One answer for each attack, in this order: "rejected", "same key" or "different keys".
    # For now this says that P rejects every reply.
    return answers
