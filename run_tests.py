#!/usr/bin/env python3
"""Validate rule structure and run each rule's detection against samples.jsonl.

This is a small Sigma subset evaluator (field modifiers contains, startswith,
endswith, all, re; keyword lists; conditions with and/or/not, parentheses,
'1 of x*', 'all of x*'). It is for checking these rules against their sample
events, not a replacement for sigma-cli or a SIEM. Needs PyYAML.
"""
import glob, json, os, re, sys, uuid
import yaml

REQUIRED = ["title", "id", "status", "description", "logsource", "detection", "level", "tags", "falsepositives", "x_triage", "x_splunk_spl", "x_data_sources"]
LEVELS = {"informational", "low", "medium", "high", "critical"}


def field_match(event, key, expected):
    parts = key.split("|")
    name, mods = parts[0], parts[1:]
    if name not in event:
        return False
    val = str(event[name]).lower()
    exp = expected if isinstance(expected, list) else [expected]
    exp = [str(e) for e in exp]

    def one(e):
        el = e.lower()
        if "re" in mods:
            return re.search(e, str(event[name]), re.I) is not None
        if "contains" in mods:
            return el in val
        if "startswith" in mods:
            return val.startswith(el)
        if "endswith" in mods:
            return val.endswith(el)
        return val == el
    return all(one(e) for e in exp) if "all" in mods else any(one(e) for e in exp)


def sel_match(event, sel):
    if isinstance(sel, list):  # keyword search over all values
        blob = " ".join(str(v) for v in event.values()).lower()
        return any(str(k).lower() in blob for k in sel)
    return all(field_match(event, k, v) for k, v in sel.items())


def evaluate(detection, event):
    names = [k for k in detection if k != "condition"]
    res = {n: sel_match(event, detection[n]) for n in names}
    cond = detection["condition"]

    def of(m):
        quant, pat = m.group(1), m.group(2)
        if pat == "them":
            hits = list(res.values())
        else:
            pre = pat.rstrip("*")
            hits = [v for k, v in res.items() if k.startswith(pre)]
        return str(all(hits) if quant == "all" else any(hits))
    cond = re.sub(r"\b(1|all) of (\w+\*?|them)", of, cond)
    cond = re.sub(r"[A-Za-z_][A-Za-z0-9_]*", lambda m: m.group(0) if m.group(0) in ("and", "or", "not", "True", "False") else str(res[m.group(0)]), cond)
    return eval(cond, {"__builtins__": {}})


def main():
    bad = 0
    rules = {}
    for path in sorted(glob.glob("*/[0-9][0-9]_*.yml")):
        r = yaml.safe_load(open(path, encoding="utf-8"))
        errs = [f"missing {k}" for k in REQUIRED if k not in r]
        try:
            uuid.UUID(str(r.get("id")))
        except ValueError:
            errs.append("bad id")
        if r.get("level") not in LEVELS:
            errs.append("bad level")
        if not any(t.startswith("attack.t") for t in r.get("tags", [])):
            errs.append("no ATT&CK technique tag")
        rules[path] = r
        if errs:
            bad += 1
            print("FAIL", path, errs)
    total = 0
    for sfile in sorted(glob.glob("*/samples.jsonl")):
        pack = os.path.dirname(sfile)
        for line in open(sfile, encoding="utf-8"):
            s = json.loads(line)
            path = f"{pack}/{s['rule']}"
            got = evaluate(rules[path]["detection"], s["event"])
            total += 1
            if got != s["expect"]:
                bad += 1
                print("FAIL", path, "expected", s["expect"], "got", got)
    print(f"{len(rules)} rules, {total} sample events, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
