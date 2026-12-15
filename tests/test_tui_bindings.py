"""Every key binding must reach a real action (audit E3/H4).

18 hotkeys were once dead because bindings said "action_scan" (Textual then
looks for `action_action_scan`). This test resolves every Binding on the App
and on every screen to an `action_<name>` method.
"""

from __future__ import annotations

import pytest

pytest.importorskip("textual")

from textual.binding import Binding  # noqa: E402

from explotica.ui import tui  # noqa: E402


def _action_name(action: str) -> tuple[str, str]:
    """'switch_tab("x")' → ('', 'switch_tab'); 'app.quit' → ('app', 'quit')."""
    head = action.split("(", 1)[0].strip()
    namespace, _, name = head.rpartition(".")
    return namespace, name


def _bindings(cls):
    for b in getattr(cls, "BINDINGS", []):
        if isinstance(b, Binding):
            yield b.key, b.action
        else:                         # tuple form (key, action[, description])
            yield b[0], b[1]


@pytest.mark.parametrize("cls", [tui.ExploticaTUI, *tui.SCREEN_CLASSES],
                         ids=lambda c: c.__name__)
def test_every_binding_resolves_to_an_action_method(cls):
    for key, action in _bindings(cls):
        assert "action_" not in action, f"{cls.__name__}[{key}] → {action!r}"
        namespace, name = _action_name(action)
        target = tui.ExploticaTUI if namespace == "app" else cls
        assert hasattr(target, f"action_{name}"), (
            f"{cls.__name__} binding {key!r} → {action!r}: no action_{name}")


def test_palette_entries_resolve_to_app_actions():
    for name, _label, _desc in tui.PALETTE_ENTRIES:
        assert hasattr(tui.ExploticaTUI, f"action_{name}"), name


def test_explotica_palette_is_not_on_textuals_ctrl_p():
    keys = {k for k, _a in _bindings(tui.ExploticaTUI)}
    assert "ctrl+p" not in keys
    assert any(a == "open_palette" for _k, a in _bindings(tui.ExploticaTUI))


def test_no_key_is_bound_twice_on_the_app():
    seen: dict[str, str] = {}
    for key, action in _bindings(tui.ExploticaTUI):
        for k in key.split(","):
            assert k not in seen, f"{k!r} bound to {seen.get(k)} and {action}"
            seen[k] = action


def test_enter_is_not_an_app_binding():
    # Enter on the host table must reach DataTable → RowSelected → action
    # menu; an App-level "enter" binding is shadowed by DataTable (E8).
    assert "enter" not in {k for k, _a in _bindings(tui.ExploticaTUI)}
