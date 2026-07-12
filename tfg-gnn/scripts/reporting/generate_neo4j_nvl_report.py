from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

from export_neo4j_nvl_graphs import DEFAULT_OUTPUT_DIR, export_graphs


ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = ROOT / "reports_nvl"
PUBLIC_GRAPHS_DIR = FRONTEND_DIR / "public" / "graphs"
REPORT_DIR = ROOT / "data" / "reports" / "neo4j_nvl"
INTERACTIVE_DIR = REPORT_DIR / "interactive_report"


def copy_graphs(source: Path, destination: Path) -> int:
    destination.mkdir(parents=True, exist_ok=True)
    count = 0
    for path in source.glob("*.json"):
        shutil.copy2(path, destination / path.name)
        count += 1
    write_graph_bundle_js(source, destination.parent / "graphs-data.js")
    return count


def write_graph_bundle_js(source: Path, output: Path) -> None:
    index_path = source / "index.json"
    bundle = {"index": {}, "graphs": {}}
    if index_path.exists():
        bundle["index"] = json.loads(index_path.read_text(encoding="utf-8"))
    for path in source.glob("*.json"):
        if path.name == "index.json":
            continue
        bundle["graphs"][path.name] = json.loads(path.read_text(encoding="utf-8"))
    output.write_text(
        "window.NVL_GRAPHS = " + json.dumps(bundle, ensure_ascii=False, separators=(",", ":")) + ";\n",
        encoding="utf-8",
    )


def run_command(command: list[str], cwd: Path) -> None:
    subprocess.run(command, cwd=str(cwd), check=True)


def npm_available() -> bool:
    return shutil.which("npm") is not None


def build_frontend(skip_install: bool, skip_build: bool) -> dict:
    result = {
        "npmAvailable": npm_available(),
        "npmInstallExecuted": False,
        "buildExecuted": False,
        "buildCopied": False,
    }
    if not result["npmAvailable"]:
        result["warning"] = "npm no esta disponible en este entorno."
        return result

    if not skip_install and not (FRONTEND_DIR / "node_modules").exists():
        run_command(["npm", "install"], FRONTEND_DIR)
        result["npmInstallExecuted"] = True
    if not skip_build:
        run_command(["npm", "run", "build"], FRONTEND_DIR)
        result["buildExecuted"] = True
        if INTERACTIVE_DIR.exists():
            shutil.rmtree(INTERACTIVE_DIR)
        shutil.copytree(FRONTEND_DIR / "dist", INTERACTIVE_DIR)
        result["buildCopied"] = True
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera el informe Neo4j NVL estatico.")
    parser.add_argument("--skip-npm-install", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--only-export", action="store_true")
    parser.add_argument("--only-build", action="store_true")
    parser.add_argument("--max-communications", type=int, default=100)
    parser.add_argument("--scenario", default="fox")
    args = parser.parse_args()

    export_index = None
    if not args.only_build:
        export_index = export_graphs(args.scenario, DEFAULT_OUTPUT_DIR, args.max_communications)
        copied = copy_graphs(DEFAULT_OUTPUT_DIR, PUBLIC_GRAPHS_DIR)
    else:
        copied = copy_graphs(DEFAULT_OUTPUT_DIR, PUBLIC_GRAPHS_DIR)

    build = {"skipped": True}
    if not args.only_export:
        build = build_frontend(args.skip_npm_install, args.skip_build)

    result = {
        "status": "ok",
        "export": export_index,
        "graphsCopiedToFrontend": copied,
        "build": build,
        "frontendDir": str(FRONTEND_DIR),
        "graphsDir": str(DEFAULT_OUTPUT_DIR),
        "interactiveReport": str(INTERACTIVE_DIR / "index.html"),
        "validation": "NEO4J NVL REPORT READY",
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
