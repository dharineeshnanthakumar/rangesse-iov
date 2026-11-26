"""Attacks on the exported adversary views, scored against ground truth (docs/ATTACKS.md).

Separation (A §2): the attack modules read only adversary views (``views``) and an explicit
prior-knowledge object (``prior``). ``score`` is the only module that loads ground truth, and
nothing it computes is passed back into an attack. ``tests/test_attacks_separation.py``
enforces this on the import graph.

Attack modules: views, prior, ownership, pqtree, order (and, later, values, vehicle, rsu).
Scoring side: score, runner.
"""
