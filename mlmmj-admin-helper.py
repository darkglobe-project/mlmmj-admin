#!/usr/bin/env python3
"""
mlmmj-admin-helper.py - Spool access helper for the mlmmj-admin panel.
Runs as the owner of the mlmmj spool (normally mail): the panel's PHP-FPM
pool runs as that user and calls it directly. All spool reads and writes
go through here. List names are accepted only if they are existing lists.

Usage:
  mlmmj-admin-helper.py <command> <listname> [args...]

Commands:
  lists                          - List all mlmmj lists
  subscribers <list>             - List subscribers (JSON array)
  list-info <list>               - List info (JSON object)
  add <list> <email>             - Add subscriber
  remove <list> <email>          - Remove subscriber
  bounces-mlmmj <list>           - mlmmj native bounce addresses (JSON array)
  bounces-log <list> [days]      - Bounce log entries (JSON array)
  bounces-summary <list> [days]  - Bounce summary per address (JSON array)
"""

import sys
import os
import json
import subprocess
from datetime import datetime, timedelta

MLMMJ_SPOOL = "/var/spool/mlmmj"
MLMMJ_SUB = "/usr/bin/mlmmj-sub"
MLMMJ_UNSUB = "/usr/bin/mlmmj-unsub"
BOUNCE_LOG = "bounce-log.jsonl"


def list_path(name):
    # Only existing lists: no path outside the spool can be built
    if name not in json.loads(cmd_lists()):
        raise ValueError("unknown list: " + name)
    return os.path.join(MLMMJ_SPOOL, name)


def cmd_lists():
    lists = []
    if not os.path.isdir(MLMMJ_SPOOL):
        return json.dumps(lists)
    for entry in sorted(os.listdir(MLMMJ_SPOOL)):
        path = os.path.join(MLMMJ_SPOOL, entry)
        if os.path.isdir(path) and os.path.isdir(
                os.path.join(path, "subscribers.d")):
            lists.append(entry)
    return json.dumps(lists)


def cmd_subscribers(listname):
    sdir = os.path.join(list_path(listname), "subscribers.d")
    subs = []
    if not os.path.isdir(sdir):
        return json.dumps(subs)
    for f in sorted(os.listdir(sdir)):
        if f.startswith('.'):
            continue
        fpath = os.path.join(sdir, f)
        try:
            with open(fpath, 'r') as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        subs.append(line.lower())
        except IOError:
            continue
    subs.sort()
    return json.dumps(subs)


def cmd_list_info(listname):
    path = list_path(listname)
    control = os.path.join(path, "control")

    # Count subscribers
    subs = json.loads(cmd_subscribers(listname))

    # Check control files
    moderated = os.path.exists(os.path.join(control, "moderated"))
    subonlypost = os.path.exists(os.path.join(control, "subonlypost"))

    prefix = ""
    prefix_file = os.path.join(control, "prefix")
    if os.path.exists(prefix_file):
        try:
            with open(prefix_file) as f:
                prefix = f.read().strip()
        except IOError:
            pass

    # Seconds an address may bounce before it is unsubscribed (mlmmj default)
    bouncelife = 432000
    bl_file = os.path.join(control, "bouncelife")
    if os.path.exists(bl_file):
        try:
            with open(bl_file) as f:
                bouncelife = int(f.read().strip())
        except (IOError, ValueError):
            pass

    info = {
        "name": listname,
        "subscribers": len(subs),
        "moderated": moderated,
        "subonlypost": subonlypost,
        "prefix": prefix,
        "bouncelife": bouncelife,
    }
    return json.dumps(info)


def cmd_add(listname, email):
    result = subprocess.run(
        [MLMMJ_SUB, "-L", list_path(listname),
         "-a", email, "-f", "-s"],
        capture_output=True, text=True)

    # Verify
    subs = json.loads(cmd_subscribers(listname))
    if email.lower() in subs:
        return json.dumps({"ok": True, "msg": "Subscribed: " + email})
    else:
        err = result.stderr.strip() or result.stdout.strip() or "Unknown error"
        return json.dumps({"ok": False, "msg": err})


def cmd_remove(listname, email):
    result = subprocess.run(
        [MLMMJ_UNSUB, "-L", list_path(listname),
         "-a", email, "-s"],
        capture_output=True, text=True)

    # Verify
    subs = json.loads(cmd_subscribers(listname))
    if email.lower() not in subs:
        return json.dumps({"ok": True, "msg": "Removed: " + email})
    else:
        err = result.stderr.strip() or result.stdout.strip() or "Unknown error"
        return json.dumps({"ok": False, "msg": err})


def cmd_bounces_mlmmj(listname):
    bdir = os.path.join(list_path(listname), "bounce")
    bounces = []
    if not os.path.isdir(bdir):
        return json.dumps(bounces)
    for f in sorted(os.listdir(bdir)):
        if not f.startswith('.') and not f.endswith('.lastmsg'):
            bounces.append(f.replace('=', '@'))
    return json.dumps(bounces)


def cmd_bounces_log(listname, days=30):
    logfile = os.path.join(list_path(listname), BOUNCE_LOG)
    bounces = []
    if not os.path.exists(logfile):
        return json.dumps(bounces)

    cutoff = (datetime.now() - timedelta(days=days)).strftime(
        "%Y-%m-%d %H:%M:%S")

    try:
        with open(logfile, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if entry.get("timestamp", "") >= cutoff:
                        bounces.append(entry)
                except (json.JSONDecodeError, KeyError):
                    continue
    except IOError:
        pass

    # Most recent first
    bounces.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return json.dumps(bounces)


def cmd_bounces_summary(listname, days=30):
    bounces = json.loads(cmd_bounces_log(listname, days))
    summary = {}

    for b in bounces:
        addr = b.get("address", "unknown")
        if addr not in summary:
            summary[addr] = {
                "address": addr,
                "count": 0,
                "hard": 0,
                "soft": 0,
                "last_bounce": "",
                "last_status": "",
                "last_diagnostic": "",
            }
        summary[addr]["count"] += 1
        bt = b.get("bounce_type", "")
        if bt == "hard":
            summary[addr]["hard"] += 1
        elif bt == "soft":
            summary[addr]["soft"] += 1
        ts = b.get("timestamp", "")
        if ts > summary[addr]["last_bounce"]:
            summary[addr]["last_bounce"] = ts
            summary[addr]["last_status"] = b.get("status", "")
            summary[addr]["last_diagnostic"] = b.get("diagnostic", "")

    result = sorted(summary.values(),
                    key=lambda x: x["count"], reverse=True)
    return json.dumps(result)


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No command specified"}))
        sys.exit(1)

    cmd = sys.argv[1]

    try:
        if cmd == "lists":
            print(cmd_lists())

        elif cmd == "subscribers" and len(sys.argv) >= 3:
            print(cmd_subscribers(sys.argv[2]))

        elif cmd == "list-info" and len(sys.argv) >= 3:
            print(cmd_list_info(sys.argv[2]))

        elif cmd == "add" and len(sys.argv) >= 4:
            print(cmd_add(sys.argv[2], sys.argv[3]))

        elif cmd == "remove" and len(sys.argv) >= 4:
            print(cmd_remove(sys.argv[2], sys.argv[3]))

        elif cmd == "bounces-mlmmj" and len(sys.argv) >= 3:
            print(cmd_bounces_mlmmj(sys.argv[2]))

        elif cmd == "bounces-log" and len(sys.argv) >= 3:
            days = int(sys.argv[3]) if len(sys.argv) >= 4 else 30
            print(cmd_bounces_log(sys.argv[2], days))

        elif cmd == "bounces-summary" and len(sys.argv) >= 3:
            days = int(sys.argv[3]) if len(sys.argv) >= 4 else 30
            print(cmd_bounces_summary(sys.argv[2], days))

        else:
            print(json.dumps({"error": "Unknown command or missing args"}))
            sys.exit(1)

    except Exception as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
