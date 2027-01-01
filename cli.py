import argparse, json, sys
from pathlib import Path
from .core import collect_snapshot, compare_snapshots, write_report

def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def main():
    parser = argparse.ArgumentParser(prog="kernelwatch", description="Read-only Linux endpoint audit and baseline comparison")
    sub = parser.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("snapshot", help="collect a live Linux snapshot")
    snap.add_argument("--out", default="kernelwatch-snapshot.json")
    snap.add_argument("--binary", action="append", dest="binaries")
    snap.add_argument("--config", action="append", dest="configs")
    cmp = sub.add_parser("compare", help="compare two saved snapshots")
    cmp.add_argument("baseline"); cmp.add_argument("current"); cmp.add_argument("--out", default="reports")
    demo = sub.add_parser("demo", help="compare the included sample snapshots")
    demo.add_argument("--out", default="reports")
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            data = collect_snapshot(args.binaries, args.configs)
            Path(args.out).write_text(json.dumps(data, indent=2), encoding="utf-8")
            print(f"Snapshot saved: {args.out}")
        else:
            if args.command == "demo":
                base, cur = "sample_data/baseline.json", "sample_data/current.json"
            else:
                base, cur = args.baseline, args.current
            result = compare_snapshots(load(base), load(cur))
            paths = write_report(result, args.out)
            print(f"Findings: {result['summary']['finding_count']} | Risk score: {result['summary']['risk_score']}/100")
            print("Reports:", *paths, sep="\n  ")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr); raise SystemExit(2)

if __name__ == "__main__":
    main()
