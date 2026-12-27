"""Words for what changed, shared by the timeline, the comparison and the reports."""
from __future__ import annotations

from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import MANUAL_FIELDS, DeviceType, Presence

APPEARED, GONE, ALTERED = "appeared", "gone", "altered"

# kind: (nature, text). The subject is a port, an address or an attribute.
KINDS: dict[str, tuple[str, str]] = {
    "device.new": (APPEARED, N_("Seen for the first time")),
    "device.returned": (APPEARED, N_("Observed again. Previous state: {before}")),
    "device.missing": (GONE, N_("No longer observed. State: {after}")),
    "device.merged": (ALTERED, N_("Merged with {before}")),
    "device.split": (ALTERED, N_("The address {subject} was moved to a separate device")),
    "address.added": (APPEARED, N_("New address {after}")),
    "address.removed": (GONE, N_("No longer uses the address {before}")),
    "service.opened": (APPEARED, N_("{subject} is open")),
    "service.closed": (GONE, N_("{subject} is no longer open")),
    "service.changed": (ALTERED, N_("{subject} now announces {after}, previously {before}")),
    "certificate.changed": (ALTERED, N_("{subject} presents another certificate")),
    "hostkey.changed": (ALTERED, N_("The {subject} host key changed")),
    "name.changed": (ALTERED, N_("Name {after}, previously {before}")),
    "value.changed": (ALTERED, N_("{subject}: {after}, previously {before}")),
    "finding.new": (APPEARED, N_("New finding: {after}")),
    "finding.resolved": (GONE, N_("Resolved finding: {before}")),
}


def nature(kind: str) -> str:
    return KINDS.get(kind, KINDS["value.changed"])[0]


def sentence(kind: str, subject: str = "", before: str = "", after: str = "") -> Message:
    """What a recorded change means. It is translated when it is displayed."""
    if kind == "manual":       # entered by the operator, written like an observed value
        kind = "value.changed"
    if kind == "value.changed" and not before:
        text = N_("{subject}: {after}")
    elif kind == "value.changed" and not after:
        text = N_("{subject}: no longer known, previously {before}")
    elif kind == "service.changed" and not before:
        text = N_("{subject} now announces {after}")
    elif kind == "service.opened" and after:
        text = N_("{subject} is open, {after}")
    elif kind in KINDS:
        text = KINDS[kind][1]
    else:
        kind, subject, text = "value.changed", subject or kind.partition(".")[0], KINDS["value.changed"][1]
    named = Message(LABELS[subject]) if kind == "value.changed" and subject in LABELS else subject
    return Message.of(text, subject=named, before=_known(before), after=_known(after))


def describe(kind: str, subject: str = "", before: str = "", after: str = "") -> str:
    return str(sentence(kind, subject, before, after))


LABELS = {**MANUAL_FIELDS, "hostname": N_("Name"), "presence": N_("State")}


def _known(value: str) -> str | Message:
    """Values taken from a closed list are translated, the others are shown as observed."""
    for choices in (Presence, DeviceType):
        if value in set(choices):
            return Message(choices(value).label)
    return value
