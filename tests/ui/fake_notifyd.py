#!/usr/bin/python3
"""A stand-in desktop notification service for CI: owns org.freedesktop.Notifications on the session bus and
writes each notification's title and body to a file, one JSON line each. Usage: fake_notifyd.py LOG"""
import json
import sys

from gi.repository import Gio, GLib

XML = """<node><interface name="org.freedesktop.Notifications">
  <method name="Notify">
    <arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
    <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/>
    <arg type="a{sv}" direction="in"/><arg type="i" direction="in"/><arg type="u" direction="out"/>
  </method>
  <method name="CloseNotification"><arg type="u" direction="in"/></method>
  <method name="GetCapabilities"><arg type="as" direction="out"/></method>
  <method name="GetServerInformation">
    <arg type="s" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/><arg type="s" direction="out"/>
  </method>
</interface></node>"""

log = open(sys.argv[1], "a", encoding="utf-8")
count = 0


def call(conn, sender, path, iface, method, params, inv):
    global count
    if method == "Notify":
        app, _, _, title, body = params.unpack()[:5]
        log.write(json.dumps({"app": app, "title": title, "body": body}, ensure_ascii=False) + "\n")
        log.flush()
        count += 1
        inv.return_value(GLib.Variant("(u)", (count,)))
    elif method == "GetCapabilities":
        inv.return_value(GLib.Variant("(as)", (["body"],)))
    elif method == "GetServerInformation":
        inv.return_value(GLib.Variant("(ssss)", ("fake", "airtight-ci", "1", "1.2")))
    else:
        inv.return_value(None)


def acquired(conn, name):
    conn.register_object("/org/freedesktop/Notifications", Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], call)
    print("fake notification service up", flush=True)


Gio.bus_own_name(Gio.BusType.SESSION, "org.freedesktop.Notifications", Gio.BusNameOwnerFlags.NONE,
                 acquired, None, lambda *_: sys.exit("could not own org.freedesktop.Notifications"))
GLib.MainLoop().run()
