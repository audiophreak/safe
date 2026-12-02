"""``safe tools`` — scanner inventory and owner-authorized installation (M3, D4)."""

from __future__ import annotations

from typing import Annotated, Any

import typer

from safe_framework.cli.common import CTX, handle, out
from safe_framework.paths import Layout, resolve_evidence_dir, resolve_state_dir
from safe_framework.scanners.toolchain import install_data, install_tool, inventory, load_manifest


def _layout() -> Layout:
    """Tools need only the directory layout, not an initialized assessment database."""
    return Layout(resolve_state_dir(CTX.state_dir), resolve_evidence_dir(CTX.evidence_dir))


tools_app = typer.Typer(no_args_is_help=True, help="Scanner tools: inventory and pinned installation (M3).")


@tools_app.command("list")
def tools_list(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Pinned tools and data, whether each is installed and verified, licence and network behaviour."""

    @handle
    def run(as_json: bool = False) -> None:
        inv = inventory(_layout())

        def human(d: dict[str, Any]) -> None:
            typer.echo(f"Tools directory: {d['tools_dir']}")
            for t in d["tools"]:
                mark = "OK " if t["available"] else "-- "
                typer.echo(f"  {mark}{t['tool_id']:12} {t['version']:10} {t['licence'][:28]:28} {t['reason']}")
            for x in d["data"]:
                mark = "OK " if x["available"] else "-- "
                typer.echo(f"  {mark}{x['data_id']:16} {str(x['version'])[:20]:20} {x['licence'][:40]}")

        out(inv, as_json, human)

    run(as_json=as_json)


@tools_app.command("install")
def tools_install(
    items: Annotated[list[str] | None, typer.Argument(help="Tool or data ids; omit with --all.")] = None,
    all_: Annotated[bool, typer.Option("--all", help="Install every pinned tool and data item.")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Download, verify (SHA-256) and install pinned tools into the SAFE tools directory."""

    @handle
    def run(as_json: bool = False) -> None:
        m = load_manifest()
        wanted = [t.id for t in m.tools] + [d.id for d in m.data] if all_ else list(items or [])
        if not wanted:
            raise typer.BadParameter("name tools to install or pass --all")
        layout = _layout()
        results = []
        for item in wanted:
            if any(t.id == item for t in m.tools):
                results.append(install_tool(layout, m.tool(item), m))
            else:
                results.append(install_data(layout, m.data_item(item), m))

        def human(d: dict[str, Any]) -> None:
            for r in d["results"]:
                typer.echo(f"{r.get('tool') or r.get('data')} {r['version']}: {r['status']}")

        out({"results": results}, as_json, human)

    run(as_json=as_json)
