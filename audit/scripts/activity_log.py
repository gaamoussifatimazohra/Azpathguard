"""EA5 - Traçabilité : qui a créé ou modifié quoi, et quand (lecture seule)."""
import argparse
import csv
import json
import re
import subprocess
from pathlib import Path

ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])",
    re.I,
)


def az(args):
    r = subprocess.run("az " + args, capture_output=True, text=True, shell=True)
    if r.returncode != 0:
        raise SystemExit(r.stderr.strip())
    return r.stdout


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--resource-group", default="rg-azpathguard-lab")
    p.add_argument("--days", type=int, default=10)
    p.add_argument("--max-events", type=int, default=1000)
    p.add_argument("--output", required=True, help="fichier CSV de sortie")
    a = p.parse_args()

    moi = az("account show --query user.name -o tsv").strip().lower()
    events = json.loads(az(
        f"monitor activity-log list -g {a.resource_group} "
        f"--offset {a.days}d --max-events {a.max_events} -o json"))

    acteurs = {}

    def qui(caller):
        c = (caller or "").lower()
        if c == moi:
            return "compte-projet"
        return acteurs.setdefault(c, f"identite-{len(acteurs) + 1}")

    rows = []
    for e in events:
        op = e["operationName"]["value"]
        if not op.lower().endswith(("/write", "/delete")):
            continue
        if e["status"]["value"] not in ("Succeeded", "Success"):
            continue
        res = e.get("resourceId", "").lower().split("/resourcegroups/")[-1]
        rows.append([e["eventTimestamp"][:19], qui(e.get("caller")), op,
                     ID.sub("<ID>", res)])

    rows.sort()
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp_utc", "acteur", "operation", "ressource"])
        w.writerows(rows)
    print(f"{len(events)} evenements lus, {len(rows)} ecritures/suppressions -> {out}")


if __name__ == "__main__":
    main()