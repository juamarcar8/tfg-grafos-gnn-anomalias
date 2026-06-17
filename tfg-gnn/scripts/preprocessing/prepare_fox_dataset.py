from pathlib import Path
import json
import pandas as pd


ROOT = Path(__file__).resolve().parents[2]

RAW_DIR = ROOT / "data" / "raw" / "fox"
PROCESSED_DIR = ROOT / "data" / "processed" / "fox"
GRAPHIDS_DIR = ROOT / "data" / "graphids" / "AIT-FOX-v1"
GNN_DIR = ROOT / "data" / "gnn"


def main():
    print("ROOT:", ROOT)
    print("RAW_DIR:", RAW_DIR)

    files = {
        "tcp_complete": RAW_DIR / "tcp_complete.csv",
        "tcp_nocomplete": RAW_DIR / "tcp_nocomplete.csv",
        "udp_complete": RAW_DIR / "udp_complete.csv",
    }

    summary = {
        "status": "ok",
        "files": {},
    }

    for name, path in files.items():
        if not path.exists():
            raise FileNotFoundError(f"Missing file: {path}")

        df_head = pd.read_csv(path, nrows=5)
        summary["files"][name] = {
            "path": str(path),
            "columns": list(df_head.columns),
            "sample_rows": len(df_head),
        }

        print(f"OK {name}: {path}")
        print(f"Columns: {len(df_head.columns)}")

    GNN_DIR.mkdir(parents=True, exist_ok=True)

    output_summary = GNN_DIR / "preprocessing_summary.json"
    with open(output_summary, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print()
    print("Initial check passed.")
    print(f"Summary written to: {output_summary}")


if __name__ == "__main__":
    main()
