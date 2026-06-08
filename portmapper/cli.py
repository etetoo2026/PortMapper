import asyncio
import json
import click
from rich.console import Console
from rich.table import Table
from .scanner import scan, expand_ports

console = Console()

@click.command()
@click.argument("host")
@click.option("--ports", default=None, help="Port range e.g. 1-1024 or 80,443,8080")
@click.option("--top", default=None, type=int, help="Scan top N well-known ports")
@click.option("--rate", default=200, help="Max concurrent connections (default 200)")
@click.option("--output", default=None, help="Save results to JSON file")
def main(host: str, ports: str, top: int, rate: int, output: str):
    """Async port scanner with service fingerprinting."""
    port_list = expand_ports(ports, top)
    console.print(f"[cyan]Scanning {host} — {len(port_list)} ports (rate={rate})[/cyan]\n")

    results = []

    async def run():
        async for result in scan(host, port_list, rate):
            results.append(result)
            banner = f"  [dim]{result.banner}[/dim]" if result.banner else ""
            console.print(f"  [green]OPEN[/green]  :{result.port}{banner}")

    asyncio.run(run())

    console.print(f"\n[bold]{len(results)} open port(s) found.[/bold]")

    if output:
        with open(output, "w") as f:
            json.dump([{"port": r.port, "banner": r.banner} for r in results], f, indent=2)
        console.print(f"[green]Saved to {output}[/green]")

if __name__ == "__main__":
    main()
