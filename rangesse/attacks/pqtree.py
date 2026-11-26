"""PQ-trees (Booth and Lueker 1976): all orders of a ground set in which given subsets are
consecutive, for A1's exact variant (A §3).

A P-node's children may be permuted freely; a Q-node's children are ordered, up to reversal.
``reduce(S)`` restricts the tree to the orders in which S is consecutive. When S contradicts
the sets already applied, it returns False and the tree is left exactly as it was: the
templates may fail after changing part of the tree, so every change is undone from a snapshot
of the nodes the reduction can touch.

The reduction follows the template formulation: mark leaves of S full, label the pertinent
nodes full or partial bottom-up, and apply templates L1, P1 to P6 and Q1 to Q3. A partial node
is always a Q-node whose children run from empty to full.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable, Iterator, Mapping
from typing import Any, Literal

Kind = Literal["L", "P", "Q"]


class _Node:
    __slots__ = ("children", "kind", "label", "parent")

    def __init__(self, kind: Kind, children: list[_Node] | None = None, label: Any = None) -> None:
        self.kind: Kind = kind
        self.children: list[_Node] = children if children is not None else []
        self.label = label
        self.parent: _Node | None = None
        for c in self.children:
            c.parent = self


class Contradiction(Exception):
    """The set cannot be made consecutive together with the sets already applied."""


FULL, PARTIAL = "full", "partial"


class PQTree:
    def __init__(self, leaves: Iterable[Hashable]) -> None:
        items = list(dict.fromkeys(leaves))
        self._leaf: dict[Hashable, _Node] = {v: _Node("L", label=v) for v in items}
        if len(items) == 1:
            self.root: _Node | None = self._leaf[items[0]]
        elif items:
            self.root = _Node("P", [self._leaf[v] for v in items])
        else:
            self.root = None
        self.applied = 0
        self.rejected = 0

    def __len__(self) -> int:
        return len(self._leaf)

    # --- Reduction --------------------------------------------------------------------------

    def reduce(self, items: Iterable[Hashable]) -> bool:
        """Make the given leaves consecutive. Unknown items are ignored. Returns False (and
        leaves the tree unchanged) if that contradicts the sets already applied."""
        s = {v for v in items if v in self._leaf}
        if len(s) <= 1 or len(s) == len(self._leaf):
            self.applied += 1
            return True
        count: dict[_Node, int] = {}
        for v in s:
            node: _Node | None = self._leaf[v]
            while node is not None:
                count[node] = count.get(node, 0) + 1
                node = node.parent
        root = self._leaf[next(iter(s))]
        while count[root] < len(s):
            assert root.parent is not None
            root = root.parent
        order = self._pertinent_postorder(root, count)
        undo = self._snapshot(order, root)
        try:
            top = self._apply_templates(order, root, count, len(s))
        except Contradiction:
            self._restore(undo)
            self.rejected += 1
            return False
        self._normalize(top)
        self.applied += 1
        return True

    def _pertinent_postorder(self, root: _Node, count: dict[_Node, int]) -> list[_Node]:
        out: list[_Node] = []
        stack: list[tuple[_Node, bool]] = [(root, False)]
        while stack:
            node, done = stack.pop()
            if done:
                out.append(node)
                continue
            stack.append((node, True))
            for c in node.children:
                if count.get(c, 0) > 0:
                    stack.append((c, False))
        return out

    def _snapshot(
        self, nodes: list[_Node], root: _Node
    ) -> list[tuple[_Node, Kind, list[_Node], _Node | None]]:
        seen: dict[_Node, None] = {}
        for node in nodes:
            seen[node] = None
            for c in node.children:
                seen[c] = None
        if root.parent is not None:
            seen[root.parent] = None
        snap = [(n, n.kind, list(n.children), n.parent) for n in seen]
        snap.append((_ROOT_MARK, "L", [], self.root))  # the tree's root pointer
        return snap

    def _restore(self, snap: list[tuple[_Node, Kind, list[_Node], _Node | None]]) -> None:
        for node, kind, children, parent in snap:
            if node is _ROOT_MARK:
                self.root = parent
                continue
            node.kind = kind
            node.children = children
            node.parent = parent

    def _replace(self, old: _Node, new: _Node) -> None:
        parent = old.parent
        new.parent = parent
        if parent is None:
            self.root = new
        else:
            parent.children[parent.children.index(old)] = new

    @staticmethod
    def _group(nodes: list[_Node]) -> _Node | None:
        """One node standing for these siblings: a new P-node over them, or the only one."""
        if not nodes:
            return None
        if len(nodes) == 1:
            return nodes[0]
        return _Node("P", list(nodes))

    def _apply_templates(
        self, order: list[_Node], root: _Node, count: dict[_Node, int], size: int
    ) -> _Node:
        label: dict[_Node, str] = {}
        leaves: dict[_Node, int] = {}

        def n_leaves(node: _Node) -> int:
            if node not in leaves:
                if node.kind == "L":
                    leaves[node] = 1
                else:
                    leaves[node] = sum(n_leaves(c) for c in node.children)
            return leaves[node]

        top = root
        for node in order:
            is_root = node is root
            if node.kind == "L":
                label[node] = FULL
                continue
            if count[node] == n_leaves(node):
                label[node] = FULL  # P1, Q1
                continue
            if node.kind == "P":
                result = self._p_templates(node, label, is_root)
            else:
                result = self._q_templates(node, label, is_root)
            if is_root:
                top = result
            else:
                label[result] = PARTIAL
        return top

    def _p_templates(self, x: _Node, label: dict[_Node, str], is_root: bool) -> _Node:
        full = [c for c in x.children if label.get(c) == FULL]
        partial = [c for c in x.children if label.get(c) == PARTIAL]
        empty = [c for c in x.children if c not in label]
        if is_root:
            if not partial:  # P2
                group = self._group(full)
                assert group is not None
                x.children = [*empty, group]
                group.parent = x
                return x
            if len(partial) == 1:  # P4
                q = partial[0]
                group = self._group(full)
                if group is not None:
                    q.children.append(group)
                    group.parent = q
                if not empty:
                    self._replace(x, q)
                    return q
                x.children = [*empty, q]
                return x
            if len(partial) == 2:  # P6
                q1, q2 = partial
                middle = self._group(full)
                kids = list(q1.children) + ([middle] if middle else []) + q2.children[::-1]
                q = _Node("Q", kids)
                if not empty:
                    self._replace(x, q)
                    return q
                x.children = [*empty, q]
                q.parent = x
                return x
            raise Contradiction
        if not partial:  # P3
            ge, gf = self._group(empty), self._group(full)
            assert ge is not None and gf is not None
            x.kind = "Q"
            x.children = [ge, gf]
            ge.parent = gf.parent = x
            return x
        if len(partial) == 1:  # P5
            q = partial[0]
            ge, gf = self._group(empty), self._group(full)
            kids = ([ge] if ge else []) + list(q.children) + ([gf] if gf else [])
            x.kind = "Q"
            x.children = kids
            for c in kids:
                c.parent = x
            return x
        raise Contradiction

    def _q_templates(self, x: _Node, label: dict[_Node, str], is_root: bool) -> _Node:
        marks = [
            "F" if label.get(c) == FULL else "P" if label.get(c) == PARTIAL else "E"
            for c in x.children
        ]
        k = len(marks)

        def run(ms: list[str]) -> tuple[int, int]:
            first = next(i for i, m in enumerate(ms) if m != "E")
            last = k - 1 - next(i for i, m in enumerate(reversed(ms)) if m != "E")
            return first, last

        first, last = run(marks)
        middle = marks[first : last + 1]
        if "E" in middle or "P" in middle[1:-1]:
            raise Contradiction  # the pertinent children must be consecutive, partials at its ends
        if not is_root:
            # Q2: the run must end at the last child, with a partial child only at its start
            def fits(ms: list[str]) -> bool:
                f, last_ = run(ms)
                return last_ == k - 1 and (ms[last_] != "P" or f == last_)

            if not fits(marks):
                if not fits(marks[::-1]):
                    raise Contradiction
                x.children.reverse()
                marks.reverse()
                first, last = run(marks)
        kids: list[_Node] = []
        for i, c in enumerate(x.children):
            if label.get(c) != PARTIAL:
                kids.append(c)
            elif i == first:
                kids.extend(c.children)  # empty -> full: its full end faces the run
            else:
                kids.extend(reversed(c.children))  # the run's other end (root only)
        x.children = kids
        for c in kids:
            c.parent = x
        return x

    def _normalize(self, top: _Node) -> None:
        """Remove one-child internal nodes, and turn two-child Q-nodes into P-nodes."""
        stack = [top]
        post: list[_Node] = []
        while stack:
            node = stack.pop()
            post.append(node)
            stack.extend(c for c in node.children if c.kind != "L")
        for node in reversed(post):
            if node.kind == "L":
                continue
            if len(node.children) == 1:
                self._replace(node, node.children[0])
            elif node.kind == "Q" and len(node.children) == 2:
                node.kind = "P"

    # --- Reading the tree -------------------------------------------------------------------

    def frontier(self, position: Mapping[Any, float] | None = None) -> list[Any]:
        """The leaves in one order the tree allows.

        Without ``position``, a P-node's children are laid out by a key that carries no
        information (the smallest label below each, i.e. a random rid), not in the order the
        templates happened to place them (SPEC-QUESTION 82). With ``position`` (each leaf's
        place in another order, e.g. spectral seriation), the hybrid order: a P-node's children
        by their mean position, and each Q-node reversed when its first child's mean position
        comes after its last child's (SPEC-QUESTION 84)."""
        out: list[Any] = []
        if self.root is None:
            return out
        smallest: dict[_Node, Any] = {}
        mean: dict[_Node, tuple[float, int]] = {}

        def neutral(node: _Node) -> Any:
            if node not in smallest:
                smallest[node] = (
                    repr(node.label) if node.kind == "L" else min(neutral(c) for c in node.children)
                )
            return smallest[node]

        def total(node: _Node) -> tuple[float, int]:
            if node not in mean:
                if node.kind == "L":
                    assert position is not None
                    mean[node] = (float(position.get(node.label, 0.0)), 1)
                else:
                    parts = [total(c) for c in node.children]
                    mean[node] = (sum(p[0] for p in parts), sum(p[1] for p in parts))
            return mean[node]

        def at(node: _Node) -> tuple[float, Any]:
            s, n = total(node)
            return (s / n, neutral(node))

        stack = [self.root]
        while stack:
            node = stack.pop()
            if node.kind == "L":
                out.append(node.label)
            elif node.kind == "P":
                key = neutral if position is None else at
                stack.extend(sorted(node.children, key=key, reverse=True))
            else:
                kids = node.children
                if position is not None and at(kids[0])[0] > at(kids[-1])[0]:
                    kids = kids[::-1]
                stack.extend(reversed(kids))
        return out

    def spans(self, order: list[Any]) -> dict[Any, tuple[int, int]]:
        """For each leaf, the range of positions it may take in ``order`` (a frontier of this
        tree) given the tree: the span of its enclosing P-node's leaves when its parent is a
        P-node (whose children may be permuted freely), else its own position, which the tree
        fixes (SPEC-QUESTION 86)."""
        pos = {label: i for i, label in enumerate(order)}
        block: dict[_Node, tuple[int, int]] = {}

        def span(node: _Node) -> tuple[int, int]:
            if node not in block:
                if node.kind == "L":
                    block[node] = (pos[node.label], pos[node.label])
                else:
                    parts = [span(c) for c in node.children]
                    block[node] = (min(p[0] for p in parts), max(p[1] for p in parts))
            return block[node]

        out: dict[Any, tuple[int, int]] = {}
        for label, leaf in self._leaf.items():
            parent = leaf.parent
            out[label] = span(parent) if parent is not None and parent.kind == "P" else span(leaf)
        return out

    def structure(self) -> Any:
        """The tree as nested tuples: a leaf label, ("P", [...]) or ("Q", [...])."""

        def build(node: _Node) -> Any:
            if node.kind == "L":
                return node.label
            return (node.kind, [build(c) for c in node.children])

        return None if self.root is None else build(self.root)

    def orders(self) -> Iterator[tuple[Any, ...]]:
        """Every order the tree allows (for tests on small trees)."""
        import itertools

        def gen(node: _Node) -> Iterator[tuple[Any, ...]]:
            if node.kind == "L":
                yield (node.label,)
                return
            child_orders = [list(gen(c)) for c in node.children]
            if node.kind == "P":
                for perm in itertools.permutations(range(len(node.children))):
                    for combo in itertools.product(*(child_orders[i] for i in perm)):
                        yield tuple(v for part in combo for v in part)
            else:
                for seq in (child_orders, child_orders[::-1]):
                    for combo in itertools.product(*seq):
                        yield tuple(v for part in combo for v in part)

        if self.root is not None:
            yield from gen(self.root)


_ROOT_MARK = _Node("L", label="<root>")
