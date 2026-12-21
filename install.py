"""Native installation entry point for an active Python virtual environment."""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(prog="python install.py")
    if sys.version_info < (3, 11):
        parser.error("Python 3.11 or later is required.")
    # Load the same installer package without importing the application's runtime
    # before its third-party Python dependencies have been installed.
    module_dir = root / "src" / "security_analyzer" / "core" / "installer"
    name = "_riftavyr_native_installer"
    spec = importlib.util.spec_from_file_location(
        name, module_dir / "__init__.py", submodule_search_locations=[str(module_dir)]
    )
    if spec is None or spec.loader is None:
        parser.error("Native installer source is missing.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        cli = importlib.import_module(f"{name}.cli_install")
        cli.add_native_arguments(parser)
        args = parser.parse_args(argv)
        if not args.dry_run and sys.prefix == sys.base_prefix:
            parser.error("Create and activate a virtual environment before installation.")
        if Path.cwd().resolve() != root:
            parser.error("Run this command from the repository root.")
        native = module.NativeInstaller()
        profile = args.profile or cli.default_profile()
        code, _ = native.install(profile=profile, assume_yes=args.yes,
                                 dry_run=args.dry_run, packages_only=args.packages_only)
        return code
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Installation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
