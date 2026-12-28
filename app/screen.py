"""The users on the printer's touchscreen: a switch for each one that is ticked, and next to it whether he is connected.
The same page, texts and choice as oc-wireguard on the Creator."""
import time

from happypage import HappyPage


def when(user):
    if user.off:
        return "Disabled", "warning"
    if user.live:
        return "Connected", "success"
    if not user.hs:
        return "Offline, never seen", "dim"
    ago = max(0, time.time() - user.hs)
    return "Offline, seen " + ("a moment ago" if ago < 60 else "%d min ago" % (ago / 60) if ago < 3600 else "%d h ago" % (ago / 3600)
                               if ago < 86400 else "%d days ago" % (ago / 86400)), "dim"


class Screen(HappyPage):
    def __init__(self, app, path):
        self.app = app
        self.last, self.looked = "", -99.0
        super().__init__("oc-wireguard", "oc-wireguard-screen", "oc_wireguard", app.VERSION, path, app.PRINTER.ip, app.PRINTER.moonraker, self.once,
                         app.STOP, app.API_PORT)

    def once(self, text):
        """The printer may be off for days: the same line is written once."""
        if text != self.last:
            self.last = text
            self.app.log(text)

    def choice(self):
        """For the web page, that asks every 5 s: the board of the printer at most twice a minute."""
        if time.monotonic() - self.looked < 30:
            return self.for_web(self.shown())
        self.looked = time.monotonic()
        return self.for_web(self.fresh())

    def parts(self):
        return {"u%d" % u.id: ("switch", u.name, {"status": True}) for u in list(self.app.USERS)}

    def first(self):
        return list(self.parts())[:self.most]

    def values(self):
        with self.app.LOCK:
            self.app.VPN.look()
            return {"u%d" % u.id: not u.off for u in self.app.USERS}

    def status(self):
        return {"u%d" % u.id: dict(zip(("text", "colour"), when(u))) for u in list(self.app.USERS)}

    def line(self):
        with self.app.LOCK:
            up, users = self.app.VPN.look(), list(self.app.USERS)
        if not self.app.CFG["enabled"]:
            return "The VPN is switched off in the page of OC WireGuard", "warning"
        if not up:
            return "VPN error: " + (self.app.VPN.error or self.app.IFACE + " is not there"), "danger"
        if not users:
            return "No users yet: add them in the page of OC WireGuard", "warning"
        live = sum(u.live for u in users)
        return "Connected now: %d of %d" % (live, len(users)), "success" if live else "dim"

    def tap(self, ident, value):
        with self.app.LOCK:
            user = self.app.find(int(ident[1:]))
            if not user:
                raise ValueError("User not found")
            try:
                self.app.switch(user, value)
            except self.app.Failed as e:
                raise ValueError(str(e))

    def change(self, ident, add):
        item = "u%d" % ident
        items = [i for i in self.now["items"] if i != item]
        if add and (self.now["on"] or items) and len(items) < self.most:
            self.set({"items": items + [item]})
        elif not add and item in self.now["items"]:
            self.set({"items": items})
        self.edited()

    def added(self, ident):
        self.change(ident, True)

    def gone(self, ident):
        self.change(ident, False)
