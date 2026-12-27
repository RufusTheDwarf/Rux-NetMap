"""Start of the graphical interface."""
from __future__ import annotations

import sys
import traceback
from types import TracebackType

from ruxnetmap import config
from ruxnetmap.core.i18n import _, language, set_language
from ruxnetmap.core.journal import close_journal, open_journal


def main(argv: list[str] | None = None) -> int:
    try:
        from PySide6.QtCore import QLibraryInfo, QLocale, Qt, QTranslator
        from PySide6.QtGui import QIcon
        from PySide6.QtWidgets import QApplication, QMessageBox
    except ImportError as exc:
        print(_('The graphical interface needs PySide6 ({error}). Install it with: pip install "rux-netmap[gui]"',
                error=exc), file=sys.stderr)
        return 5
    from ruxnetmap.ui import theme
    from ruxnetmap.ui.preferences import Preferences
    from ruxnetmap.ui.session import Session

    prefs = Preferences()
    set_language(prefs["language"] or None)
    logger = open_journal(config.data_dir() / "logs")
    if sys.platform == "win32":
        import ctypes
        # Windows groups the windows of the taskbar and chooses their icon with this identifier.
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Onlyrutsuu.RuxNetMap")
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(config.APP)
    app.setApplicationVersion(config.VERSION)
    app.setDesktopFileName("rux-netmap")
    app.setWindowIcon(QIcon(str(config.DATA / "rux.ico")))
    app.setAttribute(Qt.ApplicationAttribute.AA_DontShowIconsInMenus, False)
    # The texts of Qt itself: Yes, Cancel, the menu of a field, the days of a calendar.
    translator = QTranslator(app)
    if translator.load(f"qtbase_{language()}", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(translator)
    if QLocale().language() != (chosen := QLocale(language())).language():
        QLocale.setDefault(chosen)
    if not theme.load_fonts():
        logger.warning("The fonts of the interface could not be loaded.")
    theme.apply(app, prefs["theme"], prefs["font_points"])
    app.styleHints().colorSchemeChanged.connect(
        lambda _scheme: theme.apply(app, "system") if theme.state.choice == "system" else None)

    def unexpected(kind: type[BaseException], error: BaseException, trace: TracebackType | None) -> None:
        logger.error("Unexpected error\n%s", "".join(traceback.format_exception(kind, error, trace)))
        if window is not None:
            window.notify("alert", _("Unexpected error: {error}. The details are in the log.", error=error))
        else:
            QMessageBox.critical(None, config.APP, str(error))
    window = None
    sys.excepthook = unexpected

    from ruxnetmap.ui.window import Window
    session = Session(prefs, logger)
    window = Window(session)
    window.show()
    session.detect_tools()
    if (last := session.stores.last()) is not None:
        session.open(last)
    elif not session.stores.all():
        window.new_workspace()
    try:
        return app.exec()
    finally:
        close_journal(logger)


if __name__ == "__main__":
    raise SystemExit(main())
