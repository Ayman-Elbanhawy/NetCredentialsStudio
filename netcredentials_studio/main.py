"""
Main Qt window for NetCredentials Studio.

Copyright (c) Ayman Elbanhawy / Softwaremile.com
Code updates by OpenAI Codex for repository modernization, documentation,
and in-app help integration.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pyqtgraph as pg
from cryptography.fernet import Fernet
from PySide6.QtCore import QThread, QTimer, Qt, QUrl
from PySide6.QtGui import QAction, QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import APP_COPYRIGHT, APP_NAME, REPO_URL
from .interfaces import interface_choices
from .models import CredentialEvent
from .workers import LiveWorker, PcapWorker, probe_interface


APP_DIR = Path(__file__).resolve().parents[1]
EXPORT_DIR = APP_DIR / "exports"
DATA_DIR = APP_DIR / "NetCredentialsStudioData"
DOCS_DIR = APP_DIR / "docs"
HELP_PATH = DOCS_DIR / "help" / "index.html"
SETTINGS_PATH = DATA_DIR / "settings.json"
EXPORT_DIR.mkdir(exist_ok=True)
DATA_DIR.mkdir(exist_ok=True)


class CredentialTable(QTableWidget):
    """Table specialized for displaying parsed credential events."""

    HEADERS = ["Timestamp", "Protocol", "Username", "Password / Secret", "Source", "Destination", "Detail"]

    def __init__(self) -> None:
        super().__init__(0, len(self.HEADERS))
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.setEditTriggers(QTableWidget.NoEditTriggers)

    def add_event(self, event: CredentialEvent, mask: bool) -> None:
        """Append a row, optionally using a masked view of the secret field."""

        display = event.masked() if mask else event
        row = self.rowCount()
        self.insertRow(row)
        for col, value in enumerate(display.to_dict().values()):
            item = QTableWidgetItem(value)
            if col in (2, 3):
                item.setForeground(Qt.GlobalColor.yellow)
            self.setItem(row, col, item)
        self.resizeColumnsToContents()

    def reload(self, events: list[CredentialEvent], mask: bool) -> None:
        """Rebuild the table after filter or masking settings change."""

        self.setRowCount(0)
        for event in events:
            self.add_event(event, mask)


class MainWindow(QMainWindow):
    """Primary application window that coordinates capture, filtering, export, and help."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1360, 860)
        self.events: list[CredentialEvent] = []
        self.filtered_events: list[CredentialEvent] = []
        self.worker_thread: QThread | None = None
        self.import_worker: PcapWorker | None = None
        self.live = LiveWorker()
        self.last_count = 0
        self.settings = self.load_settings()

        self._build_menu()
        self._build_ui()
        self._connect_live()
        self.refresh_interfaces()
        self._apply_theme()
        QTimer.singleShot(250, self._warn_once)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_status_metrics)
        self.timer.start(1000)

    def _build_menu(self) -> None:
        """Create a lightweight menu so help and repository links are always reachable."""

        file_menu = self.menuBar().addMenu("&File")
        file_menu.addAction(self._action("Open Data Folder", self.open_data_folder))
        file_menu.addAction(self._action("Open Exports Folder", self.open_exports_folder))
        file_menu.addSeparator()
        file_menu.addAction(self._action("Exit", self.close))

        help_menu = self.menuBar().addMenu("&Help")
        help_menu.addAction(self._action("Open Help", self.open_help))
        help_menu.addAction(self._action("Open GitHub Repository", self.open_repository))
        help_menu.addSeparator()
        help_menu.addAction(self._action("About", self.show_about))

    def _build_ui(self) -> None:
        """Create the two-column desktop layout and connect controls to actions."""

        root = QWidget()
        layout = QHBoxLayout(root)
        self.setCentralWidget(root)

        sidebar = QVBoxLayout()
        sidebar.addWidget(QLabel("Capture Interface"))
        self.iface_combo = QComboBox()
        sidebar.addWidget(self.iface_combo)
        self.bpf_filter = QLineEdit()
        self.bpf_filter.setPlaceholderText("BPF filter, for example: tcp or port 80")
        sidebar.addWidget(self.bpf_filter)
        sidebar.addWidget(self._button("Refresh Interfaces", self.refresh_interfaces))
        sidebar.addWidget(self._button("Probe 5 Seconds", self.probe_selected))
        self.start_button = self._button("Start Capture", self.start_capture)
        self.stop_button = self._button("Stop Capture", self.stop_capture)
        self.stop_button.setEnabled(False)
        sidebar.addWidget(self.start_button)
        sidebar.addWidget(self.stop_button)
        sidebar.addSpacing(16)
        sidebar.addWidget(QLabel("Offline Analysis"))
        sidebar.addWidget(self._button("Import PCAP", self.import_pcap))
        sidebar.addWidget(self._button("Clear Session", self.clear_session))
        sidebar.addSpacing(16)
        sidebar.addWidget(QLabel("Filters"))
        self.protocol_filter = QComboBox()
        self.protocol_filter.addItem("All")
        sidebar.addWidget(self.protocol_filter)
        self.search_filter = QLineEdit()
        self.search_filter.setPlaceholderText("IP, username, protocol, keyword")
        sidebar.addWidget(self.search_filter)
        sidebar.addWidget(self._button("Apply Filters", self.apply_filters))
        sidebar.addWidget(self._button("Reset Filters", self.reset_filters))
        self.hide_secrets = QCheckBox("Hide passwords and secrets")
        self.hide_secrets.setChecked(False)
        self.hide_secrets.setToolTip("Unchecked shows captured passwords and secrets. Checked masks them with asterisks.")
        self.hide_secrets.stateChanged.connect(self.refresh_table)
        sidebar.addWidget(self.hide_secrets)
        sidebar.addSpacing(16)
        sidebar.addWidget(QLabel("Export"))
        sidebar.addWidget(self._button("Export CSV", self.export_csv))
        sidebar.addWidget(self._button("Export JSON", self.export_json))
        sidebar.addWidget(self._button("Secure Export", self.secure_export))
        sidebar.addSpacing(16)
        sidebar.addWidget(QLabel("Resources"))
        sidebar.addWidget(self._button("Open Help", self.open_help))
        sidebar.addWidget(self._button("GitHub Repo", self.open_repository))
        sidebar.addStretch(1)

        sidebar_widget = QWidget()
        sidebar_widget.setLayout(sidebar)
        sidebar_widget.setFixedWidth(285)
        layout.addWidget(sidebar_widget)

        main = QVBoxLayout()
        title = QLabel(APP_NAME)
        title.setStyleSheet("font-size: 24px; font-weight: 700;")
        main.addWidget(title)
        self.summary = QLabel("Authorized network auditing only. Captured secrets stay in memory unless exported.")
        main.addWidget(self.summary)
        self.capture_status = QLabel("Capture stopped.")
        main.addWidget(self.capture_status)
        self.repo_label = QLabel(f"Project repository: {REPO_URL}")
        self.repo_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        main.addWidget(self.repo_label)

        splitter = QSplitter(Qt.Vertical)
        self.table = CredentialTable()
        splitter.addWidget(self.table)

        bottom = QSplitter(Qt.Horizontal)
        charts = QWidget()
        charts_layout = QGridLayout(charts)
        self.timeline_plot = pg.PlotWidget(title="Credentials Over Time")
        self.protocol_plot = pg.PlotWidget(title="Protocol Distribution")
        charts_layout.addWidget(self.timeline_plot, 0, 0)
        charts_layout.addWidget(self.protocol_plot, 0, 1)
        bottom.addWidget(charts)

        self.raw_log = QTextEdit()
        self.raw_log.setReadOnly(True)
        bottom.addWidget(self.raw_log)
        splitter.addWidget(bottom)
        splitter.setSizes([520, 300])
        main.addWidget(splitter)
        layout.addLayout(main)

    def _action(self, text: str, slot) -> QAction:
        """Build a menu action that routes directly to the requested handler."""

        action = QAction(text, self)
        action.triggered.connect(slot)
        return action

    def _button(self, text: str, slot) -> QPushButton:
        """Build a push button with a shared clicked-slot pattern."""

        button = QPushButton(text)
        button.clicked.connect(slot)
        return button

    def _connect_live(self) -> None:
        """Forward worker signals into the UI so live capture updates stay centralized."""

        self.live.event.connect(self.add_event)
        self.live.log.connect(self.add_log)
        self.live.packet_seen.connect(self.on_packet_seen)
        self.live.status.connect(self.statusBar().showMessage)
        self.live.failed.connect(self.show_error)

    def _apply_theme(self) -> None:
        """Apply a consistent dark theme to the desktop client."""

        self.setStyleSheet(
            """
            QMainWindow, QWidget { background: #1e1e2f; color: #f4f7fb; }
            QMenuBar, QMenu { background: #141722; color: #f4f7fb; }
            QLineEdit, QComboBox, QTextEdit, QTableWidget {
                background: #141722; color: #f4f7fb; border: 1px solid #3a435a; border-radius: 4px;
            }
            QPushButton { background: #00a6d6; color: #061018; padding: 7px; border-radius: 4px; font-weight: 600; }
            QPushButton:hover { background: #2fc6ee; }
            QHeaderView::section { background: #293145; color: #f4f7fb; padding: 5px; border: 0; }
            """
        )

    def _warn_once(self) -> None:
        """Show a one-time operational warning about handling captured secrets safely."""

        if not self.settings.get("show_startup_warning", True):
            return
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning)
        box.setWindowTitle(APP_NAME)
        box.setText(
            "Use this tool only on networks and captures you own or are authorized to audit.\n\n"
            "Captured passwords, cookies, and tokens are sensitive. NetCredentials Studio keeps them in memory unless you export them."
        )
        dont_show = QCheckBox("Do not show this warning again")
        box.setCheckBox(dont_show)
        box.setStyleSheet(
            """
            QMessageBox { background: #f4f7fb; color: #111827; }
            QMessageBox QLabel { color: #111827; background: transparent; }
            QMessageBox QCheckBox { color: #111827; background: #ffffff; padding: 4px; }
            QMessageBox QPushButton { background: #006f91; color: #ffffff; padding: 6px 14px; border-radius: 4px; }
            """
        )
        box.exec()
        if dont_show.isChecked():
            self.settings["show_startup_warning"] = False
            self.save_settings()

    def refresh_interfaces(self) -> None:
        """Rebuild the interface chooser from the current Scapy adapter inventory."""

        self.iface_combo.clear()
        for choice in interface_choices():
            self.iface_combo.addItem(choice["label"], choice["device"])

    def probe_selected(self) -> None:
        """Capture briefly on the selected adapter to verify traffic is visible."""

        iface = str(self.iface_combo.currentData() or self.iface_combo.currentText())
        self.statusBar().showMessage("Probing selected interface...")
        QApplication.processEvents()
        count, error = probe_interface(iface, self.bpf_filter.text(), 5)
        if error:
            self.show_error(error)
            return
        QMessageBox.information(self, APP_NAME, f"Captured {count} packets in 5 seconds.")

    def start_capture(self) -> None:
        """Start live sniffing on the selected adapter."""

        iface = str(self.iface_combo.currentData() or self.iface_combo.currentText())
        if not iface:
            self.show_error("No capture interface selected.")
            return
        self.live.packet_count = 0
        self.live.credential_count = 0
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.capture_status.setText(f"Starting capture on {self.iface_combo.currentText()}")
        self.add_log(f"Starting live capture on {self.iface_combo.currentText()}")
        self.live.start(iface, self.bpf_filter.text())

    def stop_capture(self) -> None:
        """Stop live capture and summarize the session in the status area."""

        self.live.stop()
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.capture_status.setText(
            f"Capture stopped. Packets observed: {self.live.packet_count}; credential markers: {self.live.credential_count}"
        )
        self.add_log(f"Stopped live capture after {self.live.packet_count} packets.")

    def import_pcap(self) -> None:
        """Open a capture file and parse it on a worker thread."""

        file, _ = QFileDialog.getOpenFileName(self, "Import PCAP", "", "Capture Files (*.pcap *.pcapng);;All Files (*)")
        if not file:
            return
        worker = PcapWorker(Path(file))
        thread = QThread()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.event.connect(self.add_event)
        worker.log.connect(self.add_log)
        worker.finished.connect(
            lambda packets, creds: self.statusBar().showMessage(f"Imported {packets} packets, found {creds} credential markers.")
        )
        worker.finished.connect(thread.quit)
        worker.failed.connect(self.show_error)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        self.worker_thread = thread
        self.import_worker = worker
        thread.start()
        self.statusBar().showMessage(f"Importing {file}")

    def add_event(self, event: CredentialEvent) -> None:
        """Store a new event, update the filtered view, and redraw dependent widgets."""

        self.events.append(event)
        if self._matches(event):
            self.filtered_events.append(event)
            self.table.add_event(event, self.hide_secrets.isChecked())
        self.refresh_protocols()
        self.update_charts()
        self.statusBar().showMessage(f"Credential markers: {len(self.events)}")

    def add_log(self, message: str) -> None:
        """Append a status line to the raw detection log."""

        self.raw_log.append(message)

    def on_packet_seen(self, count: int) -> None:
        """Update the live capture banner without flooding the log pane."""

        self.capture_status.setText(
            f"Live capture running. Packets observed: {count}; credential markers: {self.live.credential_count}"
        )
        if count == 1 or count % 100 == 0:
            self.add_log(f"Live capture observed {count} packets.")

    def refresh_protocols(self) -> None:
        """Rebuild the protocol filter based on the current event set."""

        current = self.protocol_filter.currentText()
        values = ["All"] + sorted({event.protocol for event in self.events})
        self.protocol_filter.blockSignals(True)
        self.protocol_filter.clear()
        self.protocol_filter.addItems(values)
        self.protocol_filter.setCurrentText(current if current in values else "All")
        self.protocol_filter.blockSignals(False)

    def apply_filters(self) -> None:
        """Recompute the filtered event set and refresh dependent UI elements."""

        self.filtered_events = [event for event in self.events if self._matches(event)]
        self.refresh_table()
        self.update_charts()

    def reset_filters(self) -> None:
        """Restore the default filter state and show the full session again."""

        self.protocol_filter.setCurrentText("All")
        self.search_filter.clear()
        self.apply_filters()

    def _matches(self, event: CredentialEvent) -> bool:
        """Return True when an event satisfies the current protocol and text filters."""

        protocol = self.protocol_filter.currentText() if self.protocol_filter.count() else "All"
        if protocol != "All" and event.protocol != protocol:
            return False
        query = self.search_filter.text().strip().lower()
        if not query:
            return True
        haystack = " ".join(event.to_dict().values()).lower()
        return query in haystack

    def refresh_table(self) -> None:
        """Reload the table to reflect filter or masking changes."""

        self.table.reload(self.filtered_events, self.hide_secrets.isChecked())

    def update_charts(self) -> None:
        """Redraw the protocol distribution and event timeline charts."""

        protocols = Counter(event.protocol for event in self.filtered_events)
        self.protocol_plot.clear()
        if protocols:
            labels = list(protocols.keys())
            values = list(protocols.values())
            self.protocol_plot.addItem(pg.BarGraphItem(x=list(range(len(values))), height=values, width=0.6, brush="#00c8ff"))
            self.protocol_plot.getAxis("bottom").setTicks([[(index, label) for index, label in enumerate(labels)]])

        counts: defaultdict[str, int] = defaultdict(int)
        for event in self.filtered_events:
            counts[event.timestamp] += 1
        self.timeline_plot.clear()
        if counts:
            xs = list(range(len(counts)))
            ys = list(counts.values())
            self.timeline_plot.plot(xs, ys, pen=pg.mkPen("#ffb347", width=2), symbol="o")

    def update_status_metrics(self) -> None:
        """Refresh the summary line that tracks overall session activity."""

        current = len(self.events)
        delta = current - self.last_count
        self.last_count = current
        self.summary.setText(
            f"Credentials: {len(self.events)} total, {len(self.filtered_events)} shown | "
            f"New/sec: {delta} | Packets observed live: {self.live.packet_count}"
        )

    def clear_session(self) -> None:
        """Reset all in-memory capture state while leaving the app configured and ready."""

        self.events.clear()
        self.filtered_events.clear()
        self.table.setRowCount(0)
        self.raw_log.clear()
        self.refresh_protocols()
        self.update_charts()
        self.update_status_metrics()
        self.statusBar().showMessage("Session cleared.")

    def export_csv(self) -> None:
        """Write the currently filtered event set to a CSV file."""

        file, _ = QFileDialog.getSaveFileName(self, "Export CSV", str(EXPORT_DIR / "credentials.csv"), "CSV (*.csv)")
        if not file:
            return
        with Path(file).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CredentialTable.HEADERS)
            writer.writerow(dict(zip(CredentialTable.HEADERS, CredentialTable.HEADERS)))
            for event in self.filtered_events:
                writer.writerow(dict(zip(CredentialTable.HEADERS, event.to_dict().values())))
        self.statusBar().showMessage(f"Exported CSV: {file}")

    def export_json(self) -> None:
        """Write the currently filtered event set to a JSON document."""

        file, _ = QFileDialog.getSaveFileName(self, "Export JSON", str(EXPORT_DIR / "credentials.json"), "JSON (*.json)")
        if not file:
            return
        Path(file).write_text(json.dumps([event.to_dict() for event in self.filtered_events], indent=2), encoding="utf-8")
        self.statusBar().showMessage(f"Exported JSON: {file}")

    def secure_export(self) -> None:
        """Encrypt the export payload and emit the companion key beside it."""

        file, _ = QFileDialog.getSaveFileName(
            self, "Secure Export", str(EXPORT_DIR / "credentials.enc"), "Encrypted (*.enc)"
        )
        if not file:
            return
        key = Fernet.generate_key()
        payload = json.dumps([event.to_dict() for event in self.filtered_events], indent=2).encode("utf-8")
        Path(file).write_bytes(Fernet(key).encrypt(payload))
        Path(file + ".key").write_bytes(key)
        self.statusBar().showMessage(f"Encrypted export written: {file}. Key file was written beside it.")

    def open_help(self) -> None:
        """Open the local HTML help set, if present."""

        if not HELP_PATH.exists():
            self.show_error(f"Help file not found: {HELP_PATH}")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(HELP_PATH)))

    def open_repository(self) -> None:
        """Open the public GitHub repository in the default browser."""

        QDesktopServices.openUrl(QUrl(REPO_URL))

    def open_data_folder(self) -> None:
        """Open the writable settings/session folder for quick access."""

        QDesktopServices.openUrl(QUrl.fromLocalFile(str(DATA_DIR)))

    def open_exports_folder(self) -> None:
        """Open the export output folder in the system file browser."""

        QDesktopServices.openUrl(QUrl.fromLocalFile(str(EXPORT_DIR)))

    def show_about(self) -> None:
        """Show version, ownership, and repository details."""

        QMessageBox.information(
            self,
            f"About {APP_NAME}",
            f"{APP_NAME}\n{APP_COPYRIGHT}\n\nRepository:\n{REPO_URL}\n\n"
            "Use only on networks and packet captures you own or are authorized to audit.",
        )

    def show_error(self, message: str) -> None:
        """Return the UI to a safe state and display an actionable error message."""

        if hasattr(self, "start_button"):
            self.start_button.setEnabled(True)
        if hasattr(self, "stop_button"):
            self.stop_button.setEnabled(False)
        QMessageBox.warning(self, APP_NAME, message)
        self.statusBar().showMessage(message)

    def load_settings(self) -> dict[str, object]:
        """Load persisted user settings, falling back to sane defaults."""

        try:
            return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {"show_startup_warning": True}

    def save_settings(self) -> None:
        """Persist the settings file in the writable application data folder."""

        SETTINGS_PATH.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")


def main() -> int:
    """Application bootstrap used by both the package and the batch launcher."""

    app = QApplication(sys.argv)
    pg.setConfigOptions(antialias=True)
    window = MainWindow()
    window.show()
    return app.exec()
