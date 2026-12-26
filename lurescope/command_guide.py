"""Offline command discovery. Listing a command never invokes it."""

from __future__ import annotations

import argparse
import json
import re
import sys
from textwrap import fill

from .command_catalog import ENTRIES

TOOL = "lurescope"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid guide options. See lurescope commands --help.\n")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate flag")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def main(argv) -> int:
    parser = _Parser(prog="lurescope commands", allow_abbrev=False,
                     description="Find a task offline. Use keywords, not private messages.")
    parser.add_argument("--find", action=_Once, metavar="TEXT",
                        help='match all keywords, e.g. "audit missed fraud"; use '
                             '--find=-audit for leading hyphens')
    parser.add_argument("--json", action=_Once, nargs=0, help="print a machine-readable list")
    if any(flag.startswith("-h") or flag == "--help" for flag in argv):
        if len(argv) != 1 or argv[0] not in ("-h", "--help"):
            parser.error("help must be used alone")
    args = parser.parse_args(argv)
    return show(ENTRIES, args.find, args.json)


def show(entries, query: str | None, as_json: bool) -> int:
    terms = []
    if query is not None:
        if re.fullmatch(r"[a-zA-Z0-9 -]{1,100}", query):
            terms = query.lower().replace("-", " ").split()
        if not terms:
            print("Invalid search. Use words, numbers, spaces or hyphens (max 100).",
                  file=sys.stderr)
            return 2
    matches = []
    for name, group, summary, keywords in entries:
        corpus = " ".join((name, group, summary, keywords)).lower().replace("-", " ")
        if all(term in corpus for term in terms):
            matches.append({"name": name, "group": group, "summary": summary})
    matches.sort(key=lambda row: (row["group"], row["name"]))
    if as_json:
        print(json.dumps({"schema": "lure-command-guide-v1", "tool": TOOL,
                          "commands": matches}, sort_keys=True))
    elif not matches:
        print(f"No matches. Try fewer words or run {TOOL} commands.")
    else:
        print(f"Use {TOOL} COMMAND --help for options. Listing commands does not run them.")
        previous = None
        for row in matches:
            if row["group"] != previous:
                previous = row["group"]
                print(f"\n{previous}")
            name = row["name"]
            indent = " " * 28
            if len(name) > 24:
                print(f"  {name}")
                prefix = indent
            else:
                prefix = f"  {name:24}  "
            print(fill(row["summary"], width=80, initial_indent=prefix,
                       subsequent_indent=indent, break_on_hyphens=False))
    return 0 if matches else 1
