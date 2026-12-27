"""The map of the network: by segment, by cable or by group, with what is certain and what is only deduced."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from ipaddress import ip_address, ip_interface
from pathlib import Path
from typing import Any

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QComboBox, QFileDialog, QLineEdit, QMenu

from ruxnetmap.brand import DARK, LIGHT
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.text import atomic_output
from ruxnetmap.topology.export import Cartouche, dot, graphml, svg
from ruxnetmap.topology.graph import Edge, Graph, Layer, Node, segment_id
from ruxnetmap.topology.layout import Layout, Point, grouped, logical, physical
from ruxnetmap.ui import icons
from ruxnetmap.ui.dialogs import Dialog
from ruxnetmap.ui.map import MapView
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.theme import theme
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
    Empty,
    IconButton,
    KeyValues,
    Label,
    Notice,
    Pane,
    column,
    line,
    row,
)

VIEWS = (("logical", N_("Segments")), ("physical", N_("Cables")), ("group", N_("Groups")))
GROUPS = (("type", N_("Type")), ("vendor", N_("Vendor")), ("vlan", N_("VLAN")), ("os", N_("System")),
          ("location", N_("Location")), ("presence", N_("State")))


class Topology(Page):
    id, title, icon = "topology", N_("Topology"), "topology"
    with_search = True

    def __init__(self, session: Session):
        super().__init__(session)
        self.map = MapView()
        self.view = "logical"
        # What a view leaves out at first. The operator can always display it.
        self.left_out: dict[str, set[Layer]] = {"logical": {Layer.PHYSICAL},
                                                "physical": {Layer.GATEWAY, Layer.ROUTE},
                                                "group": {Layer.GATEWAY, Layer.ROUTE}}
        self._fresh = True
        self.views = Choices([(k, _(t)) for k, t in VIEWS])
        self.views.changed.connect(self._switch)
        self.group = QComboBox()
        for key, text in GROUPS:
            self.group.addItem(_(text), key)
        self.group.activated.connect(lambda _i: self._draw(fit=True))
        self.count = Label("", tone="muted")
        self.layers = Button(_("Relations"), self._layers, icon="layers")
        self.notes = Button("", self._notes, icon="info", kind="link")
        tools = [
            IconButton("zoom-out", _("Zoom out"), lambda: self.map.zoom(0.8)),
            IconButton("zoom-in", _("Zoom in"), lambda: self.map.zoom(1.25)),
            IconButton("fit", _("Show everything"), self.map.fit),
            IconButton("map", _("Overview"), self._overview, checkable=True),
            IconButton("link", _("Declare a link between two devices"), self._declare),
            IconButton("refresh", _("Arrange automatically"), self._arrange),
            IconButton("export", _("Export the map"), self._export)]
        tools[3].setChecked(True)
        bar = Pane(row(self.views, self.group, self.layers, self.count, None, self.notes, *tools,
                       margins=(12, 5, 8, 5)))
        self.about = Notice("", "info", (_("Remove this link"), self._remove_link))
        self.about.hide()
        self._remove = self.about.findChildren(Button)[0]
        self.uncabled = Notice(
            _("No cable is known yet. LLDP, CDP and SNMP describe them, or you can declare a link yourself."),
            "info",
            (_("Declare a link"), self._declare),
        )
        self.uncabled.hide()
        self.empty = Empty(_("Nothing to draw yet"), _("The map appears after the first scan. It shows what was "
                                                       "observed, and says how."),
                           Button(_("Prepare a discovery"), lambda: session.go.emit("discovery", None), icon="play",
                                  kind="primary"), icon="topology")
        self.setLayout(column(bar, line(), self.about, self.uncabled, self.map, self.empty, gap=0))
        self.map.chosen.connect(session.select)
        self.map.edge_chosen.connect(self._edge)
        self.map.moved.connect(self._moved)
        self.map.menu.connect(self._node_menu)
        session.selection_changed.connect(self._selection)
        session.search_changed.connect(self._search)
        session.workspace_changed.connect(self._reset)

    def _reset(self) -> None:
        self._fresh = True

    # Drawing

    def refresh(self) -> None:
        graph = self.session.data.graph
        known = bool(graph.nodes)
        self.map.setVisible(known)
        self.empty.setVisible(not known)
        self.group.setVisible(self.view == "group")
        if known:
            self._draw(fit=self._fresh)
            self._fresh = False

    def _switch(self, view: str) -> None:
        self.view = view
        self.group.setVisible(view == "group")
        self._draw(fit=True)

    @property
    def _key(self) -> str:
        return f"group:{self.group.currentData()}" if self.view == "group" else self.view

    def _graph(self) -> Graph:
        graph = self.session.data.graph
        return graph.only({layer for layer in Layer if layer not in self.hidden}) if self.hidden else graph

    @property
    def hidden(self) -> set[Layer]:
        return self.left_out[self.view]

    def _draw(self, *, fit: bool = False) -> None:
        ws = self.session.ws
        graph = self._graph()
        layout = self._layout(graph, ws.inventory.positions(self._key) if ws is not None else {})
        self.map.show_graph(graph, layout, fit=fit)
        cables = any(e.layer in (Layer.PHYSICAL, Layer.DECLARED) for e in graph.edges)
        self.uncabled.setVisible(self.view == "physical" and not cables)
        self.notes.setVisible(bool(graph.notes))
        self.notes.setText(plural(len(graph.notes), "{count} remark", "{count} remarks"))
        self._search()
        self._selection()

    def _layout(self, graph: Graph, saved: Mapping[str, Point]) -> Layout:
        if self.view == "physical":
            return physical(graph, saved)
        if self.view == "group":
            return grouped(graph, self._grouping(self.group.currentData()), saved)
        return logical(graph, saved, home=self._home())

    def _home(self) -> str:
        """The segment of the computer that observed the network comes first."""
        last = self.session.data.last_run
        try:
            return segment_id(ip_interface(last.vantage).network) if last and last.vantage else ""
        except ValueError:
            return ""

    def _grouping(self, attribute: str) -> Callable[[Node], tuple[str, str]]:
        entries = self.session.ws.scope().entries if self.session.ws is not None else ()

        def group(node: Node) -> tuple[str, str]:
            device = node.device
            if device is None:
                return "~", _("Unknown")
            if attribute == "type":
                text = _(device.type.label) if device.type.value != "unknown" else ""
            elif attribute == "presence":
                text = _(device.presence.label)
            elif attribute == "vlan":
                text = device.get("vlan") or next((str(e.vlan) for e in entries for ip in device.ips if e.vlan and
                                                   ip_address(ip) in e.network), "")
                text = f"VLAN {text}" if text else ""
            else:
                text = device.get(attribute)
            return (text.casefold(), text) if text else ("~", _("Unknown"))      # Unknown is always the last group.
        return group

    # Selection and search

    def _selection(self) -> None:
        if self.map.selected != self.session.selected:
            self.map.select(self.session.selected)

    def _search(self) -> None:
        query, devices = self.session.query, self.session.data.devices
        found = {d.id for d in self.session.matching()} if query.text else None
        self.map.set_matching(found)
        self.count.setText(_("{shown} of {total} devices", shown=len(found), total=len(devices))
                           if found is not None else plural(len(devices), "{count} device", "{count} devices"))

    def receive(self, argument: Any) -> None:
        key = str(argument)
        if key in self.map.layout_.positions:
            self.session.select(key)
            self.map.select(key, center=True)

    def _edge(self, edge: Edge | None) -> None:
        self.about.setVisible(edge is not None)
        if edge is None:
            return
        self._remove.setVisible(edge.link_id is not None)
        self.about.label.setText(self.map.about(edge))

    def _node_menu(self, key: str, position: Any) -> None:
        device = self.map.graph.nodes[key].device
        menu = QMenu(self)
        if device is not None:
            menu.addAction(icons.icon("discovery", size=16), _("Scan again…"),
                           lambda: self.session.go.emit("discovery", " ".join(device.ips)))
            menu.addAction(icons.icon("diagnostics", size=16), _("Diagnose…"),
                           lambda: self.session.go.emit("diagnostics", ("device", device.ip)))
            menu.addAction(icons.icon("link", size=16), _("Declare a link…"), self._declare)
            menu.addAction(icons.icon("devices", size=16), _("Show in the list"),
                           lambda: self.session.go.emit("devices", device.ip))
        menu.addAction(icons.icon("zoom-in", size=16), _("Bring closer"), lambda: self.map.center(key))
        menu.exec(position)

    # Tools

    def _overview(self, on: bool) -> None:
        self.map.minimap = self.map.show_legend = on
        self.map.update()

    def _layers(self) -> None:
        menu = QMenu(self)
        for layer in Layer:
            action = menu.addAction(_(layer.label))
            action.setCheckable(True)
            action.setChecked(layer not in self.hidden)
            action.setEnabled(layer is not Layer.MEMBERSHIP)
            action.toggled.connect(lambda on, chosen=layer: self._show_layer(chosen, on))
        menu.exec(self.layers.mapToGlobal(self.layers.rect().bottomLeft()))

    def _show_layer(self, layer: Layer, on: bool) -> None:
        self.hidden.discard(layer) if on else self.hidden.add(layer)
        self._draw()

    def _notes(self) -> None:
        dialog = Dialog(_("Remarks about this map"), self)
        for note in self.session.data.graph.notes:
            dialog.body.addWidget(Label(note, wrap=True, select=True))
        dialog.exec()

    def _moved(self, positions: dict[str, Point]) -> None:
        if (ws := self.session.ws) is not None:
            ws.inventory.save_positions(self._key, positions)

    def _arrange(self) -> None:
        if (ws := self.session.ws) is not None:
            ws.inventory.clear_positions(self._key)
            self._draw(fit=True)

    def _declare(self) -> None:
        dialog = LinkDialog(self.session, self)
        if dialog.exec():
            a, b, a_port, b_port, note = dialog.values()
            self.session.change(lambda ws: ws.inventory.add_link(a, b, a_port=a_port, b_port=b_port, note=note))

    def _remove_link(self) -> None:
        edge = self.map.edge
        if edge is not None and edge.link_id is not None:
            link = edge.link_id
            self.about.hide()
            self.session.change(lambda ws: ws.inventory.delete_link(link))

    # Export

    def _export(self) -> None:
        ws = self.session.ws
        if ws is None:
            return
        kinds = {"svg": _("Vector drawing") + " (*.svg)", "png": _("Image") + " (*.png)",
                 "graphml": "GraphML, Gephi, yEd (*.graphml)", "dot": "Graphviz (*.dot)"}
        name, chosen = QFileDialog.getSaveFileName(self, _("Export the map"), f"{ws.name} - {_('map')}.svg",
                                                   ";;".join(kinds.values()))
        if not name:
            return
        path = Path(name)
        kind = next((k for k, text in kinds.items() if text == chosen), "svg")
        if path.suffix.lower().lstrip(".") in kinds:
            kind = path.suffix.lower().lstrip(".")
        else:
            path = path.with_name(f"{path.name}.{kind}")
        graph, layout, about = self.map.graph, self.map.layout_, self.cartouche()
        look = LIGHT if theme() is LIGHT else DARK

        def work(_job: Any) -> Path:
            if kind == "png":
                return write_png(svg(graph, layout, look, about), path)
            text = {"svg": lambda: svg(graph, layout, look, about), "graphml": lambda: graphml(graph, layout),
                    "dot": lambda: dot(graph)}[kind]()
            with atomic_output(path) as file:
                file.write(text)
            return path
        self.session.start(_("Export of the map"), work, done=lambda found: self.session.message.emit(
            "ok", Message.of("Map written: {path}", path=found)))

    def cartouche(self) -> Cartouche:
        ws, last = self.session.ws, self.session.data.last_run
        return Cartouche(ws.name if ws else "", last.vantage if last else "",
                         local_time(last.finished_at) if last else "",
                         ", ".join(str(e.network) for e in ws.scope().entries if not e.excluded) if ws else "")


def write_png(text: str, path: Path, scale: float = 2.0) -> Path:
    """PNG image of a drawing, at most 16 000 pixels wide."""
    renderer = QSvgRenderer(text.encode())
    size = renderer.defaultSize()
    scale = min(scale, 16_000 / max(1, size.width(), size.height()))
    image = QImage(round(size.width() * scale), round(size.height() * scale), QImage.Format.Format_RGB32)
    image.fill(Qt.GlobalColor.white)
    painter = QPainter(image)
    renderer.render(painter, QRectF(image.rect()))
    painter.end()
    image.setDotsPerMeterX(round(96 * scale / 0.0254))
    image.setDotsPerMeterY(round(96 * scale / 0.0254))
    if not image.save(str(path.with_suffix(".png"))):
        raise RuxError("The image could not be written: {path}", path=path)
    return path.with_suffix(".png")


class LinkDialog(Dialog):
    """A link that the tools cannot see, stated by the operator."""

    def __init__(self, session: Session, parent: Any):
        super().__init__(_("Declare a link"), parent, _("Add the link"))
        devices = sorted(session.data.devices, key=lambda d: d.title.casefold())
        self.ends = [QComboBox(), QComboBox()]
        self.ports = [QLineEdit(), QLineEdit()]
        for box in self.ends:
            box.setEditable(True)
            box.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
            for device in devices:
                box.addItem(
                    f"{device.title}  {device.ip}" if device.ip != device.title else device.title, device.id
                )
            box.setCurrentIndex(-1)
        if session.selected:
            self.ends[0].setCurrentIndex(self.ends[0].findData(session.selected))
        for port in self.ports:
            port.setPlaceholderText(_("Port, for example Gi1/0/12"))
            port.setMaxLength(60)
        self.note = QLineEdit()
        self.note.setMaxLength(200)
        self.body.addWidget(Label(_("The link is drawn as declared, and stays distinct from what is observed."),
                                  tone="muted", wrap=True))
        self.body.addWidget(KeyValues([(_("Device"), self.ends[0]), (_("Port"), self.ports[0]),
                                       (_("Connected to"), self.ends[1]), (_("Port"), self.ports[1]),
                                       (_("Note"), self.note)]))

    def values(self) -> tuple[str, str, str, str, str]:
        a, b = (box.currentData() for box in self.ends)
        return a, b, self.ports[0].text().strip(), self.ports[1].text().strip(), self.note.text().strip()

    def accept(self) -> None:
        a, b, *_rest = self.values()
        if not a or not b or a == b:
            self.fail(_("Choose two different devices."))
            return
        super().accept()
