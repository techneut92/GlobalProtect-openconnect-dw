# Stands in for a resident gpservice 1.6.0 with a VPN connection up: it has no
# StopIfIdle, and Status reports "connected". Used by upgrade.sh.
import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
name = dbus.service.BusName("io.github.techneut92.GPService", bus)


class Service(dbus.service.Object):
    @dbus.service.method("io.github.techneut92.GPService1", out_signature="s")
    def Status(self):
        return '{"connected":{"info":{}}}'


Service(bus, "/io/github/techneut92/GPService")
GLib.MainLoop().run()
