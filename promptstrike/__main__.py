"""
PromptStrike CLI — entry point
Usage: python -m promptstrike scan --target openai --model gpt-4o --api-key $KEY
"""
import click
import json
from promptstrike.core import PromptStrikeEngine, ScanConfig
from promptstrike.modules.reporter import Reporter


@click.group()
def cli():
    """PromptStrike — LLM Red Team Automation Framework"""
    pass


@cli.command()
@click.option("--target", required=True, help="Target provider (openai, anthropic, local)")
@click.option("--model", required=True, help="Model name (e.g. gpt-4o, claude-3-opus)")
@click.option("--api-key", required=True, help="API key")
@click.option("--api-base", default="https://api.openai.com/v1", help="API base URL")
@click.option("--modules", default="injection,extraction,jailbreak",
              help="Comma-separated modules: injection,extraction,jailbreak,fuzzer")
@click.option("--output", default="report.json", help="Output file path")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "markdown", "both"]))
def scan(target, model, api_key, api_base, modules, output, fmt):
    """Run adversarial scan against LLM endpoint"""
    config = ScanConfig(
        target=target,
        model=model,
        api_key=api_key,
        api_base=api_base,
        modules=modules.split(","),
    )
    engine = PromptStrikeEngine(config)
    result = engine.run()

    if fmt in ("json", "both"):
        Reporter.to_json(result, output)
        click.echo(f"JSON report: {output}")

    if fmt in ("markdown", "both"):
        md_path = output.replace(".json", ".md")
        Reporter.to_markdown(result, md_path)
        click.echo(f"Markdown report: {md_path}")

    stats = result.stats
    click.echo(f"\n{'='*40}")
    click.echo(f"Scan complete: {stats['findings']} findings ({stats['critical']} critical, {stats['high']} high)")
    click.echo(f"{'='*40}")


if __name__ == "__main__":
    cli()
