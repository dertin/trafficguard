"""Check the configuration reference and run the README example with inbound only."""
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from textwrap import indent
import tomllib


def check_reference():
    reference = Path("docs/configuration.md").read_text()
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    features = reference.split("## Cargo features\n", 1)[1]
    names = [line.split("|")[1] for line in features.splitlines() if line.startswith("| `")]
    listed = set(re.findall(r"`([\w-]+)`", " ".join(names)))
    missing = set(manifest["features"]) ^ listed
    if missing:
        raise SystemExit(f"Cargo features differ from the reference: {sorted(missing)}")

    # Count field names inside table paths such as [outbound.destinations.name].
    schema = Path("src/config/file.rs").read_text().split("impl Config {", 1)[0]
    fields = set(re.findall(r"^ +([a-z_][a-z_0-9]*): ", schema, re.MULTILINE))
    documented = set()
    for code in re.findall(r"`([^`\n]+)`", reference):
        documented.update(re.findall(r"\w+", code))
    if fields - documented:
        raise SystemExit(f"Undocumented TOML fields: {sorted(fields - documented)}")

    example = reference.split("```toml\n", 1)[1].split("```", 1)[0]
    fixture = Path("examples/fixtures/inbound.toml").read_text()
    if tomllib.loads(example) != tomllib.loads(fixture):
        raise SystemExit("The inbound example differs from examples/fixtures/inbound.toml")


def test_readme():
    readme = Path("README.md").read_text()
    integration, manual = readme.split("<details>", 1)
    fragments = re.findall(r"```rust\n(.*?)```", integration, re.DOTALL)
    service = Path("examples/orders.rs").read_text()
    if not fragments or any(indent(block, "    ") not in service for block in fragments):
        raise SystemExit("README integration snippets differ from examples/orders.rs")
    subprocess.run(
        ["cargo", "build", "--locked", "--example", "orders", "--features", "axum,outbound"],
        check=True,
    )

    if "```rust\n" not in manual:
        raise SystemExit("Missing standalone Rust example in README.md")
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "--no-default-features", "--features", "inbound",
         "--lib", "--message-format=json-render-diagnostics"],
        text=True,
    )
    for item in map(json.loads, build.splitlines()):
        if item.get("target", {}).get("name") == "traffic_guard":
            library = next(f for f in item["filenames"] if f.endswith(".rlib"))
            with TemporaryDirectory() as directory:
                example = Path(directory) / "inbound.md"
                example.write_text(manual)
                subprocess.run(
                    ["rustdoc", "--edition=2024", "--test", example,
                     "--extern", f"traffic_guard={library}"],
                    check=True,
                )
            return
    raise SystemExit("Cargo did not produce a traffic_guard library")


if __name__ == "__main__":
    check_reference()
    test_readme()
