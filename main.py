import sys
import psutil
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTableWidget, QTableWidgetItem, QPushButton, QLabel, QLineEdit,
    QHeaderView, QMessageBox, QMenu, QAbstractItemView
)
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QAction

# --- Phân loại ---
SYSTEM_PATHS = (
    r"c:\windows",
    r"c:\program files\windows",
    r"c:\program files (x86)\windows",
    r"c:\program files\common files\microsoft shared",
    r"c:\programdata\microsoft\windows",
)

SYSTEM_USERS = {
    "nt authority\\system", "system",
    "nt authority\\local service", "local service",
    "nt authority\\network service", "network service",
    "nt authority\\local system",
}

CRITICAL = {
    "system", "system idle process", "registry", "memory compression",
    "secure system", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "dwm.exe", "fontdrvhost.exe", "spoolsv.exe", "audiodg.exe",
    "explorer.exe", "ctfmon.exe", "sihost.exe",
    "taskhostw.exe", "runtimebroker.exe", "searchhost.exe",
    "searchapp.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "textinputhost.exe",
    "applicationframehost.exe",
}

def is_system_path(exe: str) -> bool:
    if not exe:
        return False
    e = exe.lower()
    return any(e.startswith(p) for p in SYSTEM_PATHS)

def classify(info) -> str:
    name = (info.get("name") or "").lower()
    exe = info.get("exe") or ""
    user = (info.get("username") or "").lower()
    if name in CRITICAL:
        return "System"
    if user in SYSTEM_USERS:
        return "System"
    if is_system_path(exe):
        return "System"
    return "Third-party"

def safe_to_kill(category: str, name: str) -> bool:
    if category == "System":
        return False
    return (name or "").lower() not in CRITICAL

# --- Worker quét process ---
class Scanner(QThread):
    done = Signal(list)
    def run(self):
        rows = []
        for p in psutil.process_iter(["pid", "name", "exe", "username", "memory_info"]):
            try:
                i = p.info
                if i["pid"] == 0:
                    continue
                cat = classify(i)
                rows.append({
                    "pid": i["pid"],
                    "name": i["name"] or "",
                    "user": i["username"] or "",
                    "exe": i["exe"] or "",
                    "mem_mb": round((i["memory_info"].rss if i["memory_info"] else 0) / 1048576, 1),
                    "category": cat,
                    "safe": safe_to_kill(cat, i["name"] or ""),
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        self.done.emit(rows)

# --- Cửa sổ chính ---
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Process Manager")
        self.resize(1100, 650)
        self._rows = []

        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        # Top bar
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Tìm theo tên / PID / đường dẫn...")
        self.search.textChanged.connect(self.apply_filter)
        bar.addWidget(QLabel("Lọc:"))
        bar.addWidget(self.search, 1)

        self.btn_all = QPushButton("Tất cả")
        self.btn_sys = QPushButton("Hệ thống")
        self.btn_3p = QPushButton("Bên thứ 3")
        self.btn_safe = QPushButton("Có thể tắt")
        for b in (self.btn_all, self.btn_sys, self.btn_3p, self.btn_safe):
            bar.addWidget(b)
        self.btn_all.clicked.connect(lambda: self.set_mode("all"))
        self.btn_sys.clicked.connect(lambda: self.set_mode("sys"))
        self.btn_3p.clicked.connect(lambda: self.set_mode("3p"))
        self.btn_safe.clicked.connect(lambda: self.set_mode("safe"))

        self.btn_refresh = QPushButton("Làm mới")
        self.btn_refresh.clicked.connect(self.refresh)
        bar.addWidget(self.btn_refresh)
        layout.addLayout(bar)

        # Table
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Tên", "PID", "Người dùng", "Đường dẫn", "Phân loại", "RAM (MB)"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        layout.addWidget(self.table)

        self.status = QLabel("Sẵn sàng")
        layout.addWidget(self.status)

        self._mode = "all"
        self.refresh()

    def set_mode(self, m):
        self._mode = m
        self.apply_filter()

    def refresh(self):
        self.status.setText("Đang quét process...")
        self.btn_refresh.setEnabled(False)
        self._scanner = Scanner()
        self._scanner.done.connect(self.on_scan_done)
        self._scanner.start()

    def on_scan_done(self, rows):
        self._rows = rows
        self.btn_refresh.setEnabled(True)
        self.status.setText(f"Tổng: {len(rows)} process")
        self.apply_filter()

    def apply_filter(self):
        text = self.search.text().lower().strip()
        mode = self._mode
        filtered = []
        for r in self._rows:
            if mode == "sys" and r["category"] != "System":
                continue
            if mode == "3p" and r["category"] != "Third-party":
                continue
            if mode == "safe" and not r["safe"]:
                continue
            if text and text not in (
                f"{r['name']} {r['pid']} {r['exe']} {r['user']}".lower()
            ):
                continue
            filtered.append(r)

        self.table.setRowCount(len(filtered))
        for i, r in enumerate(filtered):
            vals = [r["name"], str(r["pid"]), r["user"], r["exe"], r["category"], str(r["mem_mb"])]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(v)
                if r["category"] == "System":
                    item.setBackground(QColor("#2b2b2b"))
                    item.setForeground(QColor("#c0c0c0"))
                elif r["safe"]:
                    item.setBackground(QColor("#1e3a1e"))
                self.table.setItem(i, c, item)

    def show_menu(self, pos):
        row = self.table.rowAt(pos.y())
        if row < 0:
            return
        pid_item = self.table.item(row, 1)
        name_item = self.table.item(row, 0)
        if not pid_item:
            return
        pid = int(pid_item.text())
        name = name_item.text() if name_item else "?"

        menu = QMenu(self)
        act_kill = QAction("Kết thúc process", self)
        act_open = QAction("Mở thư mục chứa file", self)
        act_copy = QAction("Copy đường dẫn", self)

        act_kill.triggered.connect(lambda: self.kill_process(pid, name))
        act_open.triggered.connect(lambda: self.open_folder(row))
        act_copy.triggered.connect(lambda: self.copy_path(row))

        menu.addAction(act_kill)
        menu.addAction(act_open)
        menu.addAction(act_copy)

        # Chặn kill nếu là system
        for r in self._rows:
            if r["pid"] == pid and not r["safe"]:
                act_kill.setEnabled(False)
                act_kill.setText("Không nên tắt (System)")
                break

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def kill_process(self, pid, name):
        ret = QMessageBox.question(
            self, "Xác nhận",
            f"Bạn có chắc muốn tắt '{name}' (PID {pid})?",
            QMessageBox.Yes | QMessageBox.No
        )
        if ret != QMessageBox.Yes:
            return
        try:
            psutil.Process(pid).terminate()
            self.status.setText(f"Đã gửi lệnh tắt PID {pid}")
            self.refresh()
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", str(e))

    def open_folder(self, row):
        import subprocess
        exe = self.table.item(row, 3).text() if self.table.item(row, 3) else ""
        if exe:
            subprocess.Popen(["explorer", "/select,", exe])

    def copy_path(self, row):
        exe = self.table.item(row, 3).text() if self.table.item(row, 3) else ""
        QApplication.clipboard().setText(exe)
        self.status.setText("Đã copy đường dẫn")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec())
