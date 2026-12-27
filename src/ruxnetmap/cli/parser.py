"""Reading the command line: argparse with our words, and the types of values shared by the commands."""
from __future__ import annotations

import argparse
import difflib
import re
import textwrap
from collections.abc import Callable, Iterable, Sequence

from ruxnetmap.cli.app import CommandError
from ruxnetmap.core.i18n import LANGUAGES, N_, Message, _

WIDTH = 100
_EXCLUSION = re.compile(r"-[A-Za-z][A-Za-z_-]*:.")      # "-tag:lab" is a part of a search, not an option
# What argparse says, and how it is said here.
_ERRORS = tuple((re.compile(pattern), text) for pattern, text in (
    (r"the following arguments are required: (?P<names>.+)", N_("Something is missing: {names}.")),
    (r"argument (?P<name>[^:]+): expected (one|at least one|\d+) arguments?", N_("{name} needs a value.")),
    (r"argument (?P<name>[^:]+): ignored explicit argument .+", N_("{name} does not take a value.")),
    (r"argument (?P<name>[^:]+): (?P<reason>.+)", N_("{name}: {reason}")),
))


class _Help(argparse.RawDescriptionHelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None) -> None:
        super().add_usage(usage, actions, groups, prefix or _("Usage: "))

    def _split_lines(self, text: str, width: int) -> list[str]:
        return textwrap.wrap(text, width, break_on_hyphens=False)      # A value is typed as it is read.


class Parser(argparse.ArgumentParser):
    """The options of one command. An error is raised, never printed, so that --json can report it too."""

    def __init__(self, path: str, width: int = WIDTH):
        super().__init__(prog=path, add_help=False, allow_abbrev=False,
                         formatter_class=lambda prog: _Help(prog, max_help_position=30, width=width))
        self.color = False       # Python 3.14 would add its own colours.
        self._width = width
        self._names: list[str] = []
        self._words: list[str] = []
        self._notes: list[str] = []
        self._examples = ""
        self._own = self.add_argument_group(_("Arguments"))
        self._options = self.add_argument_group(_("Options"))
        self._shared = self.add_argument_group(_("Global options"))
        add_shared(self._shared)

    def about(self, text: str, *examples: str) -> None:
        """What the command does, then commands to copy. The examples are never translated."""
        self.description = "\n\n".join(textwrap.fill(part, self._width) for part in text.split("\n\n"))
        self._examples = "\n".join([_("Examples:"), *(f"  {self.prog} {e}".rstrip() for e in examples)])

    def argument(self, name: str, **options) -> None:
        word = options.setdefault("metavar", name.upper())
        several = f"{word} ..." if options.get("nargs") in ("*", "+") else word
        self._words.append(f"[{several}]" if options.get("nargs") in ("*", "?") else several)
        self._own.add_argument(name, **options)

    def option(self, *names: str, **options) -> None:
        self._names += [n for n in names if n.startswith("--")]
        self._options.add_argument(*names, **options)

    def notes(self, title: str, lines: Iterable[tuple[str, str]]) -> None:
        """A list of the values that an option accepts, with their meaning."""
        shown = list(lines)
        left = max(len(name) for name, _text in shown) + 2
        out = [title]
        for name, text in shown:
            first, *others = textwrap.wrap(text, self._width - left - 2) or [""]
            out += [f"  {name:{left}}{first}", *(f"  {'':{left}}{x}" for x in others)]
        self._notes.append("\n".join(out))

    def format_help(self) -> str:
        self.usage = " ".join(["%(prog)s", *self._words, _("[options]")])
        self.epilog = "\n\n".join([*self._notes, self._examples])
        return super().format_help()

    def error(self, message: str):
        for pattern, text in _ERRORS:
            if match := pattern.fullmatch(message):
                raise CommandError(Message.of(text, **match.groupdict()), hint=self._help_hint())
        raise CommandError("{reason}", reason=message, hint=self._help_hint())

    def _help_hint(self) -> str:
        return _("All the options: {command}", command=f"{self.prog} --help")

    def read(self, words: Sequence[str], options: argparse.Namespace) -> argparse.Namespace:
        """Complete the global options with the ones of this command."""
        found, unknown = self.parse_known_intermixed_args(words, options)
        if unknown:
            raise misunderstood(unknown, [*self._names, *SHARED], self._help_hint())
        return found


def protect(words: Sequence[str]) -> list[str]:
    """Hide the minus of a search from argparse. A leading space does not change the meaning of the search."""
    return [f" {w}" if _EXCLUSION.match(w) else w for w in words]


def misunderstood(words: Sequence[str], names: Iterable[str], otherwise: str) -> CommandError:
    # The dashes make two unrelated options look alike. A typing mistake stays above 0.9.
    close = difflib.get_close_matches(words[0].partition("=")[0], names, 1, 0.8)
    return CommandError("Not understood: {words}.", words=" ".join(w.strip() for w in words),
                        hint=_("Did you mean {name}?", name=close[0]) if close else otherwise)


SHARED = ("--workspace", "--json", "--lang", "--color", "--quiet", "--verbose", "--help", "--version")


def add_shared(group) -> None:
    group.add_argument("-w", "--workspace", metavar="NAME", default="",
                       help=_("work in this workspace, without making it the current one"))
    group.add_argument("--json", action="store_true", help=_("give one JSON document instead of a text"))
    group.add_argument("--lang", metavar="CODE", type=one_of(LANGUAGES),
                       help=_("language: {codes}. The variable RUX_LANG sets it once for all",
                              codes=", ".join(LANGUAGES)))
    group.add_argument("--color", metavar="WHEN", type=one_of(("auto", "always", "never")), default="auto",
                       help=_("colours: auto, always or never. The variable NO_COLOR is honoured"))
    group.add_argument("-q", "--quiet", action="store_true", help=_("only the result and the errors"))
    group.add_argument("-v", "--verbose", action="store_true", help=_("show the log while the command works"))
    group.add_argument("-h", "--help", action="store_true", help=_("show this help"))
    group.add_argument("--version", action="store_true", help=_("show the version"))


def shared(words: Sequence[str]) -> tuple[argparse.Namespace, list[str]]:
    """The global options, wherever they are written, and the other words."""
    parser = Parser("ruxnetmap")
    return parser.parse_known_args(list(words))


# Types

def one_of(accepted: Iterable[str]) -> Callable[[str], str]:
    options = list(accepted)

    def read(text: str) -> str:
        if text.casefold() not in options:
            raise argparse.ArgumentTypeError(_('"{value}" is not accepted here. Use one of: {options}.', value=text,
                                               options=", ".join(options)))
        return text.casefold()
    return read


def number(low: int, high: int) -> Callable[[str], int]:
    def read(text: str) -> int:
        if not re.fullmatch(r"[0-9]{1,12}", text) or not low <= int(text) <= high:
            raise argparse.ArgumentTypeError(_('"{value}" is not a number between {low} and {high}.', value=text,
                                               low=low, high=high))
        return int(text)
    return read
