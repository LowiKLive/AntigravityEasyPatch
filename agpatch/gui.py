# antigravity-easy-patch: tkinter GUI.
"""Small launcher GUI: patch, DNS bypass, proxy fallback, diagnostics."""

import os
import queue
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

from . import __version__, cli, core, defender, dnsstore, i18n, netcfg, proxies, proxybridge, settings
from .i18n import tr



# ---------------------------------------------------------------------------
# Light / dark theme (System = Windows "AppsUseLightTheme")
# ---------------------------------------------------------------------------
THEME_COLORS = {
    "dark": {
        "bg": "#1e1e1e", "fg": "#e6e6e6", "field": "#2b2b2b", "select": "#3d5a80",
        "menu_bg": "#252525", "menu_fg": "#e6e6e6", "muted": "#9a9a9a",
        "border": "#5c6b80", "ok": "#7ee787", "warn": "#ffd479", "bad": "#ff8a8a",
    },
    "light": {
        "bg": "#f0f0f0", "fg": "#000000", "field": "#ffffff", "select": "#cce4ff",
        "menu_bg": "#ffffff", "menu_fg": "#000000", "muted": "#555555",
        "border": "#8b98ad", "ok": "#080", "warn": "#a80", "bad": "#a00",
    },
}
THEME_KEYS = (("auto", "gui.theme.system"), ("dark", "gui.theme.dark"),
              ("light", "gui.theme.light"))


def system_theme() -> str:
    """Windows UI theme: 0 = dark, 1 = light (AppsUseLightTheme)."""
    if os.name == "nt":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            winreg.CloseKey(key)
            return "light" if int(value) else "dark"
        except Exception:  # noqa: BLE001 - registry may be missing/restricted
            pass
    return "light"


def current_theme() -> str:
    value = str(settings.get("theme", "auto")).strip().lower()
    return value if value in ("dark", "light") else system_theme()


def _theme_widget(widget, colors):
    """Recolour raw tk widgets (ttk widgets follow the style below)."""
    try:
        cls = widget.winfo_class()
        if cls == "Menu":
            widget.configure(bg=colors["menu_bg"], fg=colors["menu_fg"],
                             activebackground=colors["select"], activeforeground=colors["fg"],
                             selectcolor=colors["field"])
        elif cls in ("Text", "Listbox", "Entry"):
            opts = {"bg": colors["field"], "fg": colors["fg"],
                    "selectbackground": colors["select"],
                    "highlightbackground": colors["bg"]}
            if cls == "Text":
                opts["insertbackground"] = colors["fg"]
            widget.configure(**opts)
        elif cls == "Frame":
            widget.configure(bg=colors["bg"])
    except (tk.TclError, AttributeError):
        pass
    for child in widget.winfo_children():
        _theme_widget(child, colors)


def apply_theme(widget, theme: str):
    colors = THEME_COLORS[theme]
    try:
        style = ttk.Style(widget)
        style.theme_use("clam")
        style.configure(".", background=colors["bg"], foreground=colors["fg"],
                        fieldbackground=colors["field"], troughcolor=colors["field"],
                        selectbackground=colors["select"], bordercolor=colors["bg"],
                        lightcolor=colors["bg"], darkcolor=colors["bg"])
        for cls in ("TButton", "TLabel", "TFrame", "TLabelframe", "TLabelframe.Label",
                    "TCheckbutton", "TRadiobutton", "TNotebook", "TNotebook.Tab"):
            style.configure(cls, background=colors["bg"], foreground=colors["fg"])
        # A thin outline keeps buttons visible against the window background.
        style.configure("TButton", borderwidth=1, relief="solid",
                        bordercolor=colors["border"], lightcolor=colors["border"],
                        darkcolor=colors["border"], focuscolor=colors["select"])
        style.map("TButton", background=[("disabled", colors["bg"]),
                                         ("active", colors["field"])],
                  bordercolor=[("active", colors["select"]),
                               ("disabled", colors["bg"])])
        style.configure("TEntry", fieldbackground=colors["field"],
                        foreground=colors["fg"], insertcolor=colors["fg"])
        style.configure("TCombobox", fieldbackground=colors["field"],
                        foreground=colors["fg"], selectbackground=colors["select"])
        style.configure("Treeview", background=colors["field"],
                        foreground=colors["fg"], fieldbackground=colors["field"])
        style.configure("TScrollbar", background=colors["bg"], troughcolor=colors["field"])
        style.configure("TCheckbutton", indicatorcolor=colors["field"],
                        selectcolor=colors["field"])
    except tk.TclError:
        pass
    try:
        widget.configure(bg=colors["bg"])
    except (tk.TclError, AttributeError):
        pass
    for name, value in (("*TCombobox*Listbox.background", colors["field"]),
                        ("*TCombobox*Listbox.foreground", colors["fg"]),
                        ("*TCombobox*Listbox.selectBackground", colors["select"])):
        try:
            widget.option_add(name, value)
        except tk.TclError:
            pass
    _theme_widget(widget, colors)


class ProxyDialog(tk.Toplevel):
    """Manage and launch stored proxies (built-in + user-added)."""

    def __init__(self, app: "App"):
        super().__init__(app.root)
        self.app = app
        self.title(tr('Прокси для запуска Antigravity'))
        self.geometry("640x360")
        self.transient(app.root)
        self.grab_set()
        self.items = []

        ttk.Label(
            self,
            text=f"{tr('Запуск Antigravity через SOCKS5-прокси с выходом не из РФ.\n')}"
                 f"{tr('Встроенный прокси — запасной вариант, если DNS-обход не работает.')}",
            padding=10, justify="left",
        ).pack(anchor="w")

        body = ttk.Frame(self, padding=(10, 0))
        body.pack(fill="both", expand=True)
        self.listbox = tk.Listbox(body, font=("Consolas", 9), activestyle="dotbox")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.listbox.bind("<Double-Button-1>", lambda _e: self.run_selected())

        buttons = ttk.Frame(self, padding=10)
        buttons.pack(fill="x")
        ttk.Button(buttons, text=tr('Запустить'), command=self.run_selected).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text=tr('Проверить'), command=self.test_selected).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text=tr('Добавить…'), command=self.add).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text=tr('Удалить'), command=self.remove).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text=tr('Закрыть'), command=self.destroy).pack(side="right")

        apply_theme(self, current_theme())
        self.refresh()

    def refresh(self):
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self.items = proxies.all_proxies()
        self.listbox.delete(0, "end")
        for proxy in self.items:
            self.listbox.insert("end", f"{proxy.label}  —  {proxy.kind}  —  {proxy.endpoint()}")
        if self.items:
            self.listbox.selection_set(0)

    def _selected(self):
        selection = self.listbox.curselection()
        if not selection:
            messagebox.showinfo(tr('Прокси'), tr('Выберите прокси в списке.'), parent=self)
            return None
        return self.items[selection[0]]

    def run_selected(self):
        proxy = self._selected()
        if proxy is None:
            return
        self.destroy()
        self.app._run(cli.cmd_run, argparse_ns(proxy=proxy.label))

    def test_selected(self):
        proxy = self._selected()
        if proxy is None:
            return
        self.app._run(cli.cmd_proxy_test, argparse_ns(name=proxy.label, timeout=12.0))
        self.after(3000, self.refresh)

    def add(self):
        url = simpledialog.askstring(
            tr('Новый прокси'),
            f"{tr('Адрес SOCKS5-прокси:\nsocks5://логин:пароль@host:port\n')}"
            f"{tr('(можно добавить #Название в конце)')}",
            parent=self,
        )
        if not url:
            return
        name = simpledialog.askstring(tr('Название'), tr('Подпись для списка (необязательно):'), parent=self)
        self.app._run(cli.cmd_proxy_add, argparse_ns(url=url, name=name or "", no_test=False))
        self.after(2500, self.refresh)

    def remove(self):
        proxy = self._selected()
        if proxy is None:
            return
        if proxy.builtin:
            messagebox.showinfo(tr('Прокси'), tr('Встроенный прокси удалить нельзя.'), parent=self)
            return
        if not messagebox.askyesno(tr('Удалить'), f"{tr('Удалить «')}{proxy.label}»?", parent=self):
            return
        self.app._run(cli.cmd_proxy_remove, argparse_ns(name=proxy.label))
        self.after(800, self.refresh)


class AuthorDialog(tk.Toplevel):
    """Author info: sites, socials, donations, email."""

    def __init__(self, app: "App"):
        super().__init__(app.root)
        self.title(tr('Автор — LowiK'))
        self.geometry("560x780")
        apply_theme(self, current_theme())
        self.minsize(520, 640)
        self.transient(app.root)
        self.grab_set()

        ttk.Label(self, text="LowiK", font=("Segoe UI", 14, "bold"), padding=10).pack(anchor="w")
        ttk.Label(
            self, justify="left", padding=(10, 0),
            text=tr('Все соцсети, донаты, почта и проекты — на lowik.watch.'),
        ).pack(anchor="w")

        def section(title, items):
            ttk.Label(self, text=title, font=("Segoe UI", 10, "bold"), padding=(10, 8)).pack(anchor="w")
            frame = ttk.Frame(self, padding=(10, 0))
            frame.pack(fill="x")
            for label, url in items:
                row = ttk.Frame(frame)
                row.pack(fill="x", pady=2)
                ttk.Label(row, text=label).pack(side="left")
                ttk.Button(row, text=tr('Открыть'), command=lambda u=url: webbrowser.open(u)).pack(side="right")

        self.SITES = [
            (tr('lowik.watch — главный сайт'), "https://lowik.watch"),
            ("tools.lowik.watch", "https://tools.lowik.watch"),
            ("proxy.lowik.watch", "https://proxy.lowik.watch"),
        ]
        self.SOCIALS = [
            (tr('Telegram-канал @LowiK_Live'), "https://t.me/LowiK_Live"),
            (tr('Форум @LowiKForum'), "https://t.me/LowiKForum"),
            (tr('Чат @LowiKLiveChat'), "https://t.me/LowiKLiveChat"),
            ("YouTube @LowiKLive", "https://www.youtube.com/@LowiKLive"),
        ]
        self.DONATIONS = [
            (tr('Dalink — оптимально (только донаты)'), "https://dalink.to/lowiklive"),
            (tr('ЮMoney-кошелёк — оптимально (реквизиты в ЛС)'), "https://t.me/LowiKLiveChat"),
            (tr('Звёзды ТГ / Telegram Premium — оптимально (в ЛС)'), "https://t.me/LowiKLiveChat"),
            (tr('Крипта (CryptoBot) — многоразовый счёт'), "https://t.me/send?start=IV67xqvalTwx"),
            (tr('Звёзды под постами ТГК — самое неоптимальное'), "https://t.me/LowiK_Live"),
        ]
        section(tr('Сайты'), self.SITES)
        section(tr('Соцсети'), self.SOCIALS)
        section(tr('Донаты и поддержка'), self.DONATIONS)

        ttk.Label(
            self, justify="left", padding=(10, 8),
            text=f"{tr('Dalink — только для донатов, не для покупки подписок.\n')}"
                 f"{tr('ЮMoney-кошелёк, звёзды ТГ и Telegram Premium (желательно): напишите\n')}"
                 f"{tr('«Хочу задонатить» в форум (ветка «Помощь») или чат ТГ-канала —\n')}"
                 f"{tr('реквизиты и способ пришлют в ЛС.\n')}"
                 f"{tr('Крипта через CryptoBot — многоразовый счёт (USDT, TON, SOL, TRX, BTC,\n')}"
                 f"{tr('ETH, DOGE, LTC, BNB, USDC), ссылка не меняется при смене кошельков.\n')}"
                 f"{tr('Звёзды под постами @LowiK_Live (1 руб = 1 звезда) — большая комиссия,\n')}"
                 f"{tr('самый неоптимальный способ.\n\n')}"
                 f"{tr('Почта для сотрудничества: sotrudnichestvo.lowikskrr@gmail.com')}",
        ).pack(anchor="w")
        ttk.Button(self, text=tr('Закрыть'), command=self.destroy).pack(pady=10)


class DnsServersDialog(tk.Toplevel):
    """Manage user-added geo-bypass DNS resolvers (IPv4/IPv6/DoT/DoQ/DoH)."""

    TYPES = ["udp4", "udp6", "dot", "doq", "doh"]

    def __init__(self, app: "App"):
        super().__init__(app.root)
        self.app = app
        self.title(tr('DNS-серверы для обхода геоблока'))
        self.geometry("620x460")
        self.transient(app.root)
        self.grab_set()

        ttk.Label(
            self,
            text=f"{tr('Добавляйте свои DNS-серверы, которые подменяют geo-заблокированные\n')}"
                 f"{tr('домены Google (Gemini, AI Studio, Cloud Code и др.) на прокси-узлы.\n')}"
                 f"{tr('Подходят только резолверы из категории «Обход геоблока» (DoH/DoT/DoQ/UDP).\n')}"
                 f"{tr('Обычные публичные DNS (8.8.8.8 и т.п.) обход не обеспечат.')}",
            padding=10, justify="left",
        ).pack(anchor="w")

        body = ttk.Frame(self, padding=(10, 0))
        body.pack(fill="both", expand=True)

        self.listbox = tk.Listbox(body, height=8)
        self.listbox.pack(fill="x")
        btns = ttk.Frame(body, padding=(0, 6))
        btns.pack(fill="x")
        ttk.Button(btns, text=tr('Удалить выбранное'), command=self.remove_selected).pack(side="left")
        ttk.Button(btns, text=tr('Проверить все (dns-test)'), command=lambda: app._run(cli.cmd_dns_test, argparse_ns(quick=False))).pack(side="right")

        form = ttk.LabelFrame(body, text=tr('Добавить сервер'), padding=8)
        form.pack(fill="x", pady=(8, 0))
        self.name_var = tk.StringVar()
        self.type_var = tk.StringVar(value="doh")
        self.value_var = tk.StringVar()
        self.host_var = tk.StringVar()
        self.bootstrap_var = tk.StringVar()

        def field(row, label, widget):
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=2)
            widget.grid(row=row, column=1, sticky="ew", pady=2)

        form.columnconfigure(1, weight=1)
        apply_theme(self, current_theme())
        field(0, tr('Имя:'), ttk.Entry(form, textvariable=self.name_var))
        type_cb = ttk.Combobox(form, textvariable=self.type_var, values=self.TYPES, state="readonly", width=10)
        field(1, tr('Тип:'), type_cb)
        field(2, tr('Адрес (IP/URL):'), ttk.Entry(form, textvariable=self.value_var))
        field(3, tr('Хост (DoT/DoQ/DoH):'), ttk.Entry(form, textvariable=self.host_var))
        field(4, "Bootstrap IP (DoH):", ttk.Entry(form, textvariable=self.bootstrap_var))
        ttk.Button(form, text=tr('Добавить'), command=self.add).grid(row=5, column=0, columnspan=2, pady=(6, 0))

        self.refresh()
    def refresh(self):
        self.listbox.delete(0, "end")
        entries = dnsstore.list_user()
        self._user_names = [e.get("name", "") for e in entries]
        for e in entries:
            transports = []
            if e.get("doh"):
                transports.append("DoH")
            if e.get("supports_udp"):
                transports.append("UDP")
            if e.get("supports_dot"):
                transports.append("DoT")
            if e.get("doq"):
                transports.append("DoQ")
            self.listbox.insert("end", f"{e.get('name')}  [{', '.join(transports) or '?'}]  {e.get('host')}")

    def add(self):
        name = self.name_var.get().strip()
        typ = self.type_var.get().strip()
        value = self.value_var.get().strip()
        if not name or not value:
            messagebox.showwarning("DNS", tr('Укажите имя и адрес.'), parent=self)
            return
        try:
            entry = dnsstore.normalize(name, typ, value, host=self.host_var.get().strip(),
                                       bootstrap=self.bootstrap_var.get().strip())
        except ValueError as exc:
            messagebox.showerror("DNS", str(exc), parent=self)
            return
        dnsstore.add(entry)
        for v in (self.name_var, self.value_var, self.host_var, self.bootstrap_var):
            v.set("")
        self.refresh()
        self.app.say(f"{tr('DNS-сервер добавлен: ')}{entry['name']}")

    def remove_selected(self):
        sel = self.listbox.curselection()
        if not sel:
            return
        names = getattr(self, "_user_names", [])
        name = names[sel[0]] if sel[0] < len(names) else self.listbox.get(sel[0]).split("  ")[0].strip()
        if not messagebox.askyesno(tr('Удалить'), f"{tr('Удалить «')}{name}»?", parent=self):
            return
        dnsstore.remove(name)
        self.refresh()
        self.app.say(f"{tr('DNS-сервер удалён: ')}{name}")


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(f"antigravity-easy-patch {__version__}")
        root.geometry("820x620")
        root.minsize(720, 520)

        menubar = tk.Menu(root, tearoff=0)
        lang_menu = tk.Menu(menubar, tearoff=0)
        self._lang_var = tk.StringVar(value=i18n.get_language())
        for code, label in (("ru", "Русский"), ("en", "English")):
            lang_menu.add_radiobutton(label=label, value=code, variable=self._lang_var,
                                      command=self._change_language)
        menubar.add_cascade(label=i18n.t("gui.menu.language"), menu=lang_menu)
        theme_menu = tk.Menu(menubar, tearoff=0)
        self._theme_var = tk.StringVar(value=str(settings.get("theme", "auto")))
        for code, key in THEME_KEYS:
            theme_menu.add_radiobutton(label=i18n.t(key), value=code, variable=self._theme_var,
                                       command=self._change_theme)
        menubar.add_cascade(label=i18n.t("gui.menu.theme"), menu=theme_menu)
        self._menubar, self._lang_menu, self._theme_menu = menubar, lang_menu, theme_menu
        root.config(menu=menubar)
        self._theme = current_theme()
        apply_theme(root, self._theme)

        self.queue = queue.Queue()
        self.installs = []
        self._busy = False

        head = ttk.Frame(root, padding=10)
        head.pack(fill="x")
        ttk.Label(head, text=f"antigravity-easy-patch {__version__}", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        self.lbl_desc1 = ttk.Label(
            head, justify="left",
            text=i18n.t("gui.head.desc1"),
        )
        self.lbl_desc1.pack(anchor="w")
        self.lbl_desc2 = ttk.Label(
            head, justify="left",
            text=i18n.t("gui.head.desc2"),
        )
        self.lbl_desc2.pack(anchor="w", pady=(4, 0))

        self.status = ttk.Label(head, text=i18n.t("gui.status.checking"), font=("Segoe UI", 10))
        self.status.pack(anchor="w", pady=(8, 0))

        row1 = ttk.Frame(root, padding=(10, 4))
        row1.pack(fill="x")
        self.b_apply = ttk.Button(row1, text=i18n.t("gui.btn.patch"), command=self.do_apply)
        self.b_apply.pack(side="left", padx=(0, 6))
        self.b_shortcut_desktop = ttk.Button(row1, text=i18n.t("gui.btn.shortcut_desktop"), command=lambda: self.do_shortcut("desktop"))
        self.b_shortcut_desktop.pack(side="left", padx=(0, 6))
        self.b_shortcut_start = ttk.Button(row1, text=i18n.t("gui.btn.shortcut_start"), command=lambda: self.do_shortcut("start"))
        self.b_shortcut_start.pack(side="left", padx=(0, 6))
        self.b_rb = ttk.Button(row1, text=i18n.t("gui.btn.rollback"), command=self.do_rollback)
        self.b_rb.pack(side="left", padx=(0, 6))
        self.b_diag = ttk.Button(row1, text=i18n.t("gui.btn.diag"), command=self.do_diag)
        self.b_diag.pack(side="left")

        row2 = ttk.Frame(root, padding=(10, 0))
        row2.pack(fill="x")
        self.b_region = ttk.Button(row2, text=i18n.t("gui.btn.region"), command=self.do_region)
        self.b_region.pack(side="left", padx=(0, 6))
        self.b_proxy = ttk.Button(row2, text=i18n.t("gui.btn.proxy"), command=self.do_proxy)
        self.b_proxy.pack(side="left", padx=(0, 6))
        self.b_proxy_stop = ttk.Button(row2, text=i18n.t("gui.btn.proxy_stop"), command=self.do_proxy_stop)
        self.b_proxy_stop.pack(side="left", padx=(0, 6))
        self.b_proxy_import = ttk.Button(row2, text=i18n.t("gui.btn.proxy_import"), command=self.do_proxy_import)
        self.b_proxy_import.pack(side="left", padx=(0, 6))
        self.b_proxy_temp = ttk.Button(row2, text=i18n.t("gui.btn.proxy_remove_temp"), command=self.do_proxy_remove_temp)
        self.b_proxy_temp.pack(side="left", padx=(0, 6))

        row3 = ttk.Frame(root, padding=(10, 0))
        row3.pack(fill="x")
        self.b_dnstest = ttk.Button(row3, text=i18n.t("gui.btn.dns_test"), command=self.do_dns_test)
        self.b_dnstest.pack(side="left", padx=(0, 6))
        self.b_dns = ttk.Button(row3, text=i18n.t("gui.btn.dns"), command=self.do_dns)
        self.b_dns.pack(side="left", padx=(0, 6))
        self.b_dns_rb = ttk.Button(row3, text=i18n.t("gui.btn.dns_rollback"), command=self.do_dns_rollback)
        self.b_dns_rb.pack(side="left", padx=(0, 6))
        self.b_author = ttk.Button(row3, text=i18n.t("gui.btn.author"), command=self.do_author)
        self.b_author.pack(side="left", padx=(0, 6))
        self.b_dns_srv = ttk.Button(row3, text=i18n.t("gui.btn.dns_servers"), command=self.do_dns_servers)
        self.b_dns_srv.pack(side="left", padx=(0, 6))
        self.b_vpn_only = ttk.Button(row3, text=i18n.t("gui.btn.vpn_only"), command=self.do_vpn_only)
        self.b_vpn_only.pack(side="left")

        row4 = ttk.Frame(root, padding=(10, 4))
        row4.pack(fill="x")
        self.b_defender = ttk.Button(row4, text=i18n.t("gui.btn.defender"), command=self.do_defender)
        self.b_defender.pack(side="left", padx=(0, 6))
        self.b_defender_status = ttk.Button(row4, text=i18n.t("gui.btn.defender_status"), command=self.do_defender_status)
        self.b_defender_status.pack(side="left", padx=(0, 6))
        self.var_defender_auto = tk.BooleanVar(value=bool(settings.get("defender_auto", False)))
        self.cb_defender_auto = ttk.Checkbutton(
            row4, text=i18n.t("gui.cb.defender_auto"),
            variable=self.var_defender_auto, command=self._toggle_defender_auto,
        )
        self.cb_defender_auto.pack(side="left")

        row5 = ttk.Frame(root, padding=(10, 0))
        row5.pack(fill="x")
        self.b_compat_setup = ttk.Button(row5, text=i18n.t("gui.btn.compat_setup"), command=self.do_compat_setup)
        self.b_compat_setup.pack(side="left", padx=(0, 6))
        self.b_compat_import = ttk.Button(row5, text=i18n.t("gui.btn.compat_import"), command=self.do_compat_import)
        self.b_compat_import.pack(side="left", padx=(0, 6))
        self.b_compat_status = ttk.Button(row5, text=i18n.t("gui.btn.compat_status"), command=self.do_compat_status)
        self.b_compat_status.pack(side="left", padx=(0, 6))
        self.b_features = ttk.Button(row5, text=i18n.t("gui.btn.features"), command=self.do_features)
        self.b_features.pack(side="left")

        self._i18n_widgets = [
            (self.b_apply, "gui.btn.patch"),
            (self.b_shortcut_desktop, "gui.btn.shortcut_desktop"),
            (self.b_shortcut_start, "gui.btn.shortcut_start"),
            (self.b_rb, "gui.btn.rollback"),
            (self.b_diag, "gui.btn.diag"),
            (self.b_region, "gui.btn.region"),
            (self.b_proxy, "gui.btn.proxy"),
            (self.b_proxy_stop, "gui.btn.proxy_stop"),
            (self.b_proxy_import, "gui.btn.proxy_import"),
            (self.b_proxy_temp, "gui.btn.proxy_remove_temp"),
            (self.b_dnstest, "gui.btn.dns_test"),
            (self.b_dns, "gui.btn.dns"),
            (self.b_dns_rb, "gui.btn.dns_rollback"),
            (self.b_author, "gui.btn.author"),
            (self.b_dns_srv, "gui.btn.dns_servers"),
            (self.b_vpn_only, "gui.btn.vpn_only"),
            (self.b_defender, "gui.btn.defender"),
            (self.b_defender_status, "gui.btn.defender_status"),
            (self.cb_defender_auto, "gui.cb.defender_auto"),
            (self.b_compat_setup, "gui.btn.compat_setup"),
            (self.b_compat_import, "gui.btn.compat_import"),
            (self.b_compat_status, "gui.btn.compat_status"),
            (self.b_features, "gui.btn.features"),
            (self.lbl_desc1, "gui.head.desc1"),
            (self.lbl_desc2, "gui.head.desc2"),
        ]

        self.log = scrolledtext.ScrolledText(root, font=("Consolas", 9), state="disabled", wrap="word")
        self.log.pack(fill="both", expand=True, padx=10, pady=(6, 10))

        self.root.after(100, self._poll)
        self.root.after(2500, self._auto_defender)
        self.refresh()
        # second pass: colour raw tk widgets created above (log, listboxes, menus)
        apply_theme(root, self._theme)

    # -- helpers ------------------------------------------------------------
    def say(self, msg: str):
        msg = i18n.tr(msg)
        self.log.configure(state="normal")
        self.log.insert("end", msg.rstrip() + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _poll(self):
        try:
            while True:
                item = self.queue.get_nowait()
                if isinstance(item, str) and item.startswith("__done__"):
                    if int(item[len("__done__"):]) != getattr(self, "_cmd_gen", 0):
                        continue  # stale completion from an older command
                    if getattr(self, "_unlock_after", None):
                        try:
                            self.root.after_cancel(self._unlock_after)
                        except tk.TclError:
                            pass
                        self._unlock_after = None
                    self._busy = False
                    self._set_buttons(True)
                    self.refresh()
                else:
                    self.say(item)
        except queue.Empty:
            pass
        except Exception as exc:  # noqa: BLE001 - never kill the poll loop
            try:
                self.say(i18n.t("gui.status.internal_error") + str(exc))
            except Exception:
                pass
        finally:
            try:
                self.root.after(100, self._poll)
            except tk.TclError:
                pass

    def _set_buttons(self, enabled: bool):
        for button in (self.b_apply, self.b_shortcut_desktop, self.b_shortcut_start,
                       self.b_dns, self.b_dns_rb, self.b_rb,
                       self.b_diag, self.b_region, self.b_proxy, self.b_dnstest, self.b_author,
                       self.b_proxy_stop, self.b_proxy_import, self.b_proxy_temp,
                       self.b_dns_srv, self.b_defender, self.b_defender_status,
                       self.b_vpn_only, self.b_compat_setup, self.b_compat_import,
                       self.b_compat_status, self.b_features):
            button.configure(state="normal" if enabled else "disabled")

    def _run(self, fn, *args, **kwargs):
        thread = getattr(self, "_active_thread", None)
        if self._busy or (thread is not None and thread.is_alive()):
            self.say(i18n.t("gui.status.busy"))
            return
        self._busy = True
        self._cmd_gen = getattr(self, "_cmd_gen", 0) + 1
        generation = self._cmd_gen
        self._active_thread = None
        name = getattr(fn, "__name__", i18n.t("gui.status.command"))
        self.say(i18n.t("gui.status.running") + f"{name}…")

        def worker():
            import contextlib

            class QueueWriter:
                def __init__(self, q):
                    self.q = q
                    self.buf = ""

                def write(self, s):
                    self.buf += s
                    while "\n" in self.buf:
                        line, self.buf = self.buf.split("\n", 1)
                        if line.strip():
                            self.q.put(line)

                def flush(self):
                    if self.buf.strip():
                        self.q.put(self.buf)
                        self.buf = ""

            writer = QueueWriter(self.queue)
            try:
                with contextlib.redirect_stdout(writer), contextlib.redirect_stderr(writer):
                    code = fn(*args, **kwargs)
                writer.flush()
                code_text = {
                    0: i18n.t("gui.status.success"),
                    1: i18n.t("gui.status.error"),
                    2: i18n.t("gui.status.warning"),
                }.get(code, str(code))
                self.queue.put(f"{i18n.t('gui.status.return_code')}{code} — {code_text})")
            except Exception as exc:  # noqa: BLE001 - show every failure in the log
                writer.flush()
                self.queue.put(f"{i18n.t('gui.status.error')}: {exc}")
            finally:
                self.queue.put(f"__done__{generation}")

        self._set_buttons(False)
        self._active_thread = threading.Thread(target=worker, daemon=True)
        self._active_thread.start()
        # Safety net: never leave the UI permanently locked by a hung command.
        # A timer left over from a previous run must not unlock this one.
        if getattr(self, "_unlock_after", None):
            try:
                self.root.after_cancel(self._unlock_after)
            except tk.TclError:
                pass
        self._timer_gen = generation
        self._unlock_after = self.root.after(
            180000, lambda: self._unlock_if_hung(generation))

    def _unlock_if_hung(self, generation: int = 0):
        # A stale timer from an older command must never unlock a newer one.
        if generation != getattr(self, "_cmd_gen", 0):
            return
        if self._busy:
            self._busy = False
            self._set_buttons(True)
            self.say(i18n.t("gui.status.too_long"))

    # -- actions ------------------------------------------------------------
    def refresh(self):
        self.installs = core.find_installs()
        if not self.installs:
            self.status.configure(text=i18n.t("gui.status.no_install"),
                                  foreground=THEME_COLORS[self._theme]["bad"])
            return
        self._states = [core.check_state(inst.core_path).state for inst in self.installs]
        self._versions = [core.read_app_version(inst) or "?" for inst in self.installs]
        self._ds = netcfg.dns_status_fast()
        self._bridge = proxybridge.is_running()
        self._pin_suffix = ""
        self._render_status()
        pins = self._ds.get("pinned") or []
        if self._ds.get("hosts_active") and pins:
            self._start_pin_probe(tuple(pins))

    def _render_status(self):
        states = getattr(self, "_states", [])
        versions = getattr(self, "_versions", [])
        ds = getattr(self, "_ds", {"hosts_active": False})
        bridge = getattr(self, "_bridge", False)
        text = (i18n.t("gui.status.version") + f"{', '.join(versions)}"
                + i18n.t("gui.status.installs") + f"{len(versions)}"
                + i18n.t("gui.status.patch") + f"{', '.join(states)}"
                + i18n.t("gui.status.dns")
                + (i18n.t("gui.status.dns_on") if ds['hosts_active'] else i18n.t("gui.status.dns_off"))
                + f"{getattr(self, '_pin_suffix', '')}"
                + i18n.t("gui.status.bridge")
                + (i18n.t("gui.status.bridge_on") if bridge else i18n.t("gui.status.bridge_off")))
        colors = THEME_COLORS[self._theme]
        if states and all(state == "patched" for state in states):
            color = colors["ok"]
        elif any(state in ("unpatched", "ambiguous", "unknown") for state in states):
            color = colors["warn"]
        else:
            color = colors["bad"]
        self.status.configure(text=text, foreground=color)

    def _start_pin_probe(self, key):
        """Check hosts-pin liveness in the background; never block the Tk loop."""
        if (getattr(self, "_pin_probe_key", None) == key
                and getattr(self, "_pin_probe_active", False)):
            return
        cached = netcfg.pin_cache_get(key)
        if cached is not None:
            self._pin_probe_key = key
            self._pin_probe_active = False
            self._pin_suffix = self._pin_suffix_for(cached)
            self._render_status()
            return
        self._pin_probe_active = True
        self._pin_probe_key = key

        def worker():
            health = netcfg.pin_health_cached(key, timeout=3.0)

            def apply():
                if getattr(self, "_pin_probe_key", None) != key:
                    return
                self._pin_probe_active = False
                self._pin_suffix = self._pin_suffix_for(health)
                self._render_status()

            try:
                self.root.after(0, apply)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True).start()

    @staticmethod
    def _pin_suffix_for(health):
        if health.get("checked") and not health.get("ok"):
            return i18n.t("gui.status.pin_dead")
        return ""

    def _change_language(self):
        code = self._lang_var.get()
        i18n.set_language(code, persist=True)
        i18n.set_current(code)
        for widget, key in getattr(self, "_i18n_widgets", []):
            try:
                widget.configure(text=i18n.t(key))
            except tk.TclError:
                pass
        try:
            self._menubar.entryconfig(0, label=i18n.t("gui.menu.language"))
            self._menubar.entryconfig(1, label=i18n.t("gui.menu.theme"))
            for index, (_code, key) in enumerate(THEME_KEYS):
                self._theme_menu.entryconfig(index, label=i18n.t(key))
        except (tk.TclError, AttributeError):
            pass
        self._render_status()
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.say(i18n.t("gui.status.lang_changed"))

    def _auto_defender(self):
        """Try the Defender exclusion once in the background; UAC may appear."""
        if not defender.auto_enabled():
            return

        def worker():
            try:
                res = defender.auto_exclude()
                status = str(res.get("status") or "")
                if status in ("added", "already"):
                    self.queue.put(f"{tr('Defender: папка ')}{res.get('folder')}{tr(' в исключениях (')}{status}).")
                elif status == "declined":
                    self.queue.put(f"{tr('Defender: добавление исключения отменено (UAC). ')}"
                                   f"{tr('Можно повторить кнопкой «Defender: исключить папку».')}")
                elif status not in ("cached", "skipped"):
                    self.queue.put(f"{tr('Defender: не удалось добавить исключение (')}{status}): "
                                   f"{res.get('error', '')}")
            except Exception as exc:  # noqa: BLE001 - background helper must not crash Tk
                self.queue.put(f"{tr('Defender: ошибка авто-исключения: ')}{exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_defender_auto(self):
        enabled = bool(self.var_defender_auto.get())
        settings.save({"defender_auto": enabled})
        self.say(i18n.t("gui.defender.auto_on" if enabled else "gui.defender.auto_off"))
        if enabled:
            self._auto_defender()

    def do_defender(self):
        self._run(cli.cmd_defender_exclude, argparse_ns(
            folder="", remove=False, no_elevate=False,
            files_only=False, force_folder=False, dry_run=False,
        ))

    def do_defender_status(self):
        self._run(cli.cmd_defender_status, argparse_ns(folder=""))

    def _change_theme(self):
        setting = self._theme_var.get()
        settings.save({"theme": setting})
        self._theme = current_theme()
        apply_theme(self.root, self._theme)
        labels = {"auto": "gui.theme.system", "dark": "gui.theme.dark",
                  "light": "gui.theme.light"}
        self.say(i18n.t("gui.theme.changed") + i18n.t(labels.get(setting, "gui.theme.system")))

    def do_apply(self):
        self._run(cli.cmd_apply, argparse_ns(force=False))

    def do_rollback(self):
        self._run(cli.cmd_rollback, argparse_ns())

    def do_features(self):
        self._run(cli.cmd_features, argparse_ns(force=False, action="enable"))

    def do_compat_setup(self):
        self._run(cli.cmd_compat_setup, argparse_ns())

    def do_compat_import(self):
        path = filedialog.askopenfilename(
            parent=self.root,
            title=i18n.t("gui.btn.compat_import"),
            filetypes=[(i18n.t("gui.file.exe"), "*.exe"), (i18n.t("gui.file.all"), "*.*")],
        )
        if not path:
            return
        self._run(cli.cmd_compat_import, argparse_ns(path=path))

    def do_compat_status(self):
        self._run(cli.cmd_compat_status, argparse_ns())

    def do_shortcut(self, location="both"):
        self._run(cli.cmd_shortcut, argparse_ns(location=location))

    def do_dns(self):
        self._run(cli.cmd_dns_apply, argparse_ns(dry_run=False, frontend=False))

    def do_dns_rollback(self):
        self._run(cli.cmd_dns_rollback, argparse_ns())

    def do_dns_test(self):
        self._run(cli.cmd_dns_test, argparse_ns(quick=True))

    def do_diag(self):
        self._run(cli.cmd_diagnostics, argparse_ns())

    def do_region(self):
        self._run(cli.cmd_region, argparse_ns())

    def do_proxy(self):
        ProxyDialog(self)

    def do_proxy_stop(self):
        self._run(cli.cmd_proxy_stop, argparse_ns())

    def do_proxy_import(self):
        self._run(cli.cmd_proxy_import, argparse_ns(max=20))

    def do_proxy_remove_temp(self):
        self._run(cli.cmd_proxy_remove_temp, argparse_ns())

    def do_vpn_only(self):
        self._run(cli.cmd_vpn_only, argparse_ns())

    def do_author(self):
        AuthorDialog(self)

    def do_dns_servers(self):
        DnsServersDialog(self)


def argparse_ns(**kw):
    import argparse
    ns = argparse.Namespace(
        path="", force=False, dry_run=False, proxy="", no_proxy=False,
        fallback=False, url="", name="", no_test=False, timeout=12.0,
        bridge=False, quick=False, upstream="", port=0, watch="",
        type="", value="", host="", bootstrap="", frontend=False, location="both",
        no_defender=False, remove=False, no_elevate=False, files_only=False,
        force_folder=False, folder="", version="",
    )
    for key, value in kw.items():
        setattr(ns, key, value)
    return ns


def run():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()
