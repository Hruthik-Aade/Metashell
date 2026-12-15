"""Shared UI primitives for the MetaShell TUI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Label, RichLog, Static


@dataclass(slots=True)
class PaletteCommand:
    """One command palette entry."""

    name: str
    help_text: str
    callback: Callable[[], None]

class SectionHeader(Horizontal):
    """Reusable section header with optional subtitle and actions."""

    DEFAULT_CSS = """
    SectionHeader {
        height: auto;
        min-height: 1;
        align: left middle;
        background: #111111;
        border-bottom: solid #1e1e1e;
        padding: 0 1;
    }

    SectionHeader .section-copy {
        width: 1fr;
        height: auto;
        content-align: left middle;
    }

    SectionHeader .section-title {
        color: #ff5252;
        text-style: bold;
        height: auto;
    }

    SectionHeader .section-subtitle {
        color: #7b7b7b;
        height: auto;
    }
    """

    def __init__(
        self,
        title: str,
        *actions: Widget,
        subtitle: str = "",
        title_id: str | None = None,
        subtitle_id: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._title = title
        self._subtitle = subtitle
        self._title_id = title_id
        self._subtitle_id = subtitle_id
        self._actions = list(actions)

    def compose(self) -> ComposeResult:
        with Vertical(classes="section-copy"):
            yield Label(self._title, classes="section-title", id=self._title_id)
        for idx, action in enumerate(self._actions):
            if idx == 0:
                action.add_class("primary-action")
            yield action


class MetricCard(Static):
    """Compact metric card used throughout the app."""

    DEFAULT_CSS = """
    MetricCard {
        width: 1fr;
        min-height: 7;
        background: #111111;
        border: round #202020;
        padding: 1 2;
        margin-right: 1;
    }

    MetricCard.-success { border: round #255925; }
    MetricCard.-warning { border: round #6b5418; }
    MetricCard.-error { border: round #7a2222; }
    MetricCard.-info { border: round #224d73; }
    """

    _STATE_CLASSES = {
        "default": "",
        "success": "-success",
        "warning": "-warning",
        "error": "-error",
        "info": "-info",
    }

    def __init__(
        self,
        title: str,
        value: str = "",
        detail: str = "",
        state: str = "default",
        **kwargs,
    ) -> None:
        super().__init__("", **kwargs)
        self._title = title
        self._value = value
        self._detail = detail
        self._state = state

    def on_mount(self) -> None:
        self.update_metric()

    def update_metric(
        self,
        title: str | None = None,
        value: str | None = None,
        detail: str | None = None,
        state: str | None = None,
    ) -> None:
        if title is not None:
            self._title = title
        if value is not None:
            self._value = value
        if detail is not None:
            self._detail = detail
        if state is not None:
            self._state = state

        for css_class in ("-success", "-warning", "-error", "-info"):
            self.remove_class(css_class)
        state_class = self._STATE_CLASSES.get(self._state, "")
        if state_class:
            self.add_class(state_class)

        renderable = (
            f"[dim]{self._title}[/dim]\n"
            f"[bold white]{self._value}[/bold white]\n"
            f"[dim]{self._detail}[/dim]"
        )
        self.update(renderable)


class StatusBanner(Static):
    """Shared status / info banner."""

    DEFAULT_CSS = """
    StatusBanner {
        min-height: 3;
        height: auto;
        padding: 1 2;
        background: #0e0e0e;
        border-left: tall #2a2a2a;
        color: #a2a2a2;
        content-align: left middle;
    }

    StatusBanner.-success { border-left: tall #2f7f38; color: #d7f4da; }
    StatusBanner.-warning { border-left: tall #9a7622; color: #fff2c2; }
    StatusBanner.-error { border-left: tall #a03636; color: #ffd9d9; }
    StatusBanner.-info { border-left: tall #3a638f; color: #dbeaff; }
    """

    _LEVEL_CLASSES = {
        "success": "-success",
        "warning": "-warning",
        "error": "-error",
        "info": "-info",
    }

    def set_status(self, message: str, level: str = "info") -> None:
        for css_class in self._LEVEL_CLASSES.values():
            self.remove_class(css_class)
        css_class = self._LEVEL_CLASSES.get(level)
        if css_class:
            self.add_class(css_class)
        self.update(message)


class EmptyState(Vertical):
    """Small reusable empty-state panel."""

    DEFAULT_CSS = """
    EmptyState {
        height: 1fr;
        align: center middle;
        content-align: center middle;
        padding: 1 3;
        background: #0c0c0c;
        border: dashed #1e1e1e;
    }

    EmptyState .empty-title {
        color: #f0f0f0;
        text-style: bold;
        height: auto;
    }

    EmptyState .empty-body {
        color: #888888;
        height: auto;
        margin-top: 1;
        margin-bottom: 1;
    }

    EmptyState Button {
        min-width: 18;
    }
    """

    def __init__(
        self,
        title: str,
        body: str,
        action_label: str | None = None,
        action_id: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._title = title
        self._body = body
        self._action_label = action_label
        self._action_id = action_id

    def compose(self) -> ComposeResult:
        yield Static(self._title, classes="empty-title")
        if self._body:
            yield Static(self._body, classes="empty-body")
        if self._action_label and self._action_id:
            yield Button(self._action_label, id=self._action_id, variant="primary")


class ActionStrip(Horizontal):
    """Horizontal cluster of operator actions."""

    DEFAULT_CSS = """
    ActionStrip {
        height: auto;
        padding: 1 0 0 0;
    }

    ActionStrip Button {
        min-width: 12;
        margin-right: 1;
    }
    """


class ActionGrid(Vertical):
    """Grid-like action cluster built from rows for reliable terminal layout."""

    DEFAULT_CSS = """
    ActionGrid {
        height: auto;
        padding: 1 0;
    }

    ActionGrid .action-row {
        height: auto;
        padding: 0 0 1 0;
    }

    ActionGrid .action-tile {
        width: 1fr;
        margin-right: 1;
        background: #101010;
        border: round #1e1e1e;
        padding: 1 1;
    }

    ActionGrid .action-tile-help {
        height: auto;
        color: #7d7d7d;
        padding: 0 1;
    }

    ActionGrid .action-tile Button {
        width: 1fr;
        min-width: 0;
        margin-right: 0;
    }
    """

    def __init__(
        self,
        actions: list[tuple[str, str, str, str]],
        *,
        columns: int = 2,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._actions = actions
        self._columns = max(1, columns)

    def compose(self) -> ComposeResult:
        for index in range(0, len(self._actions), self._columns):
            row_actions = self._actions[index:index + self._columns]
            with Horizontal(classes="action-row"):
                for offset, (label, action_id, detail, variant) in enumerate(row_actions):
                    with Vertical(classes="action-tile"):
                        button = Button(label, id=action_id, variant=variant)
                        if index == 0 and offset == 0:
                            button.add_class("primary-action")
                            button.add_class("hero-action")
                        yield button
                        if detail:
                            yield Static(detail, classes="action-tile-help")


class ConfirmDialog(ModalScreen[bool]):
    """Reusable confirmation dialog."""

    DEFAULT_CSS = """
    ConfirmDialog {
        align: center middle;
        background: #020202 78%;
    }

    ConfirmDialog #confirm_panel {
        width: 78;
        max-width: 90;
        height: auto;
        background: #0e0e0e;
        border: heavy #320a0a;
        padding: 1 2;
    }

    ConfirmDialog #confirm_body {
        color: #c5c5c5;
        margin: 1 0;
    }

    ConfirmDialog #confirm_panel .section-title {
        color: #ff5a5a;
        text-style: bold;
    }

    ConfirmDialog #confirm_actions {
        height: auto;
        align: right middle;
    }
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=False)]

    def __init__(
        self,
        title: str,
        body: str,
        *,
        confirm_label: str = "Confirm",
        cancel_label: str = "Cancel",
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._title = title
        self._body = body
        self._confirm_label = confirm_label
        self._cancel_label = cancel_label

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm_panel"):
            yield Static(self._title, classes="section-title")
            yield Static(self._body, id="confirm_body")
            with Horizontal(id="confirm_actions"):
                yield Button(self._cancel_label, id="confirm_cancel")
                yield Button(self._confirm_label, id="confirm_accept", variant="error")

    def action_cancel(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm_accept":
            self.dismiss(True)
        else:
            self.dismiss(False)


class KeyboardHelpScreen(ModalScreen[None]):
    """Keyboard help overlay."""

    DEFAULT_CSS = """
    KeyboardHelpScreen {
        align: center middle;
        background: #020202 74%;
    }

    KeyboardHelpScreen #help_panel {
        width: 110;
        max-width: 120;
        height: 34;
        background: #0d0d0d;
        border: heavy #260808;
        padding: 0;
    }

    KeyboardHelpScreen #help_log {
        height: 1fr;
        background: #070707;
        border: none;
        padding: 0 1;
    }

    KeyboardHelpScreen #help_footer {
        height: auto;
        color: #8c8c8c;
        padding: 1 2;
        border-top: solid #1e1e1e;
    }
    """

    BINDINGS = [Binding("escape", "close_help", "Close", show=False)]

    def __init__(self, sections: list[tuple[str, list[tuple[str, str]]]], **kwargs) -> None:
        super().__init__(**kwargs)
        self._sections = sections

    def compose(self) -> ComposeResult:
        with Vertical(id="help_panel"):
            yield SectionHeader(
                "Keyboard Help",
                Button("Close", id="help_close"),
                subtitle="Core MetaShell shortcuts and operator flows.",
            )
            yield RichLog(id="help_log", highlight=True, markup=True, wrap=True)
            yield Static(
                "  [dim]Tip:[/dim] Use the command palette for tab jumps and app-level actions.",
                id="help_footer",
            )

    def on_mount(self) -> None:
        log = self.query_one("#help_log", RichLog)
        log.clear()
        for title, rows in self._sections:
            log.write(f"\n[bold red]{title}[/bold red]")
            log.write("[dim]" + "─" * 56 + "[/dim]")
            for key, desc in rows:
                log.write(f"  [bold white]{key:<18}[/bold white] {desc}")

    def action_close_help(self) -> None:
        self.dismiss()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "help_close":
            self.dismiss()


class MetaShellCommandProvider(Provider):
    """Command palette provider for MetaShell-specific navigation and actions."""

    def _commands(self) -> Iterable[PaletteCommand]:
        return self.app.iter_palette_commands()

    async def discover(self) -> Hits:
        for command in self._commands():
            yield DiscoveryHit(command.name, command.callback, help=command.help_text)

    async def search(self, query: str) -> Hits:
        matcher = self.matcher(query)
        for command in self._commands():
            if (match := matcher.match(command.name)) > 0:
                yield Hit(
                    match,
                    matcher.highlight(command.name),
                    command.callback,
                    help=command.help_text,
                )
