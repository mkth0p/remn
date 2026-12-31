"""Detection rules proposed from a confirmed attack (docs/attack-rules.md).

`propose.build` reads the records of the steps the analyst confirmed, describes each by what was done
(shapes.py), keeps only words that are public (words.py), looks for the fewest of them that match
nothing on known-clean machines (clean.py), and runs the rule on altered copies of the attack
(variations.py). It proposes; the analyst decides.
"""
