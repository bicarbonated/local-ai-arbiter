"""Command-line interface for LocalAIArbiter."""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from .client import OwnerControl
from .configuration import (
    ConfigurationError,
    add_client,
    add_model,
    disable_client,
    initialize,
    load_installation,
    load_owner_control_context,
    read_credential_file,
)
from .paths import AppPaths
from .server import serve


def emit(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def owner(paths: AppPaths) -> OwnerControl:
    context = load_owner_control_context(paths)
    return OwnerControl(
        context["owner_token"],
        endpoint=f"http://{context['host']}:{context['owner_port']}",
    )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="local-ai-arbiter", description="Coordinate one local AI worker tree at a time through a durable FIFO queue.")
    result.add_argument("--home", type=Path, help="Installation root. Defaults to LOCAL_AI_ARBITER_HOME or the platform default.")
    result.add_argument("--verbose", action="store_true")
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create an empty local installation without overwriting existing state.")
    validate_parser = commands.add_parser(
        "validate",
        help="Validate local configuration and credentials without starting a worker.",
    )
    validate_parser.add_argument(
        "--verify-artifacts",
        action="store_true",
        help="Stream and verify every registered artifact before returning success.",
    )
    commands.add_parser("serve", help="Run the owner and public loopback services.")
    model = commands.add_parser("model", help="Manage local model declarations.").add_subparsers(dest="model_command", required=True)
    add = model.add_parser("add", help="Register a local worker declaration. Restart the service after a change.")
    add.add_argument("declaration", type=Path)
    client = commands.add_parser("client", help="Manage client credentials.").add_subparsers(dest="client_command", required=True)
    client_add = client.add_parser("add", help="Create one client credential for one model operation.")
    client_add.add_argument("client_id")
    client_add.add_argument("--display-name", required=True)
    client_add.add_argument("--model", required=True)
    client_add.add_argument("--operation", required=True)
    client_disable = client.add_parser("disable", help="Disable a client and remove its active token.")
    client_disable.add_argument("client_id")
    credential = client.add_parser("inspect-credential", help="Validate and summarize a credential file without printing its token.")
    credential.add_argument("path", type=Path)
    owner_parser = commands.add_parser("owner", help="Use the local owner-control API.").add_subparsers(dest="owner_command", required=True)
    owner_parser.add_parser("status")
    for name in ("approve", "deny", "force-eject", "reconcile"):
        action = owner_parser.add_parser(name)
        action.add_argument("ticket")
    return result


def run(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    paths = AppPaths.from_home(args.home)
    if args.command == "init":
        emit(initialize(paths))
        return 0
    if args.command == "validate":
        config, secrets = load_installation(
            paths, verify_artifacts=args.verify_artifacts
        )
        emit(
            {
                "ok": True,
                "home": str(paths.home),
                "models": len(config["models"]),
                "clients": len(config["clients"]),
                "owner_token_configured": bool(secrets["owner_token"]),
                "catalog_empty": not config["models"] and not config["clients"],
                "artifacts_verified": bool(args.verify_artifacts),
            }
        )
        return 0
    if args.command == "serve":
        serve(paths)
        return 0
    if args.command == "model" and args.model_command == "add":
        model = add_model(paths, args.declaration)
        emit({"ok": True, "model_id": model["model_id"], "operations": model["operations"], "restart_required": True})
        return 0
    if args.command == "client" and args.client_command == "add":
        emit({"ok": True, **add_client(paths, client_id=args.client_id, display_name=args.display_name, model_id=args.model, operation=args.operation), "restart_required": True})
        return 0
    if args.command == "client" and args.client_command == "disable":
        emit({"ok": True, **disable_client(paths, args.client_id), "restart_required": True})
        return 0
    if args.command == "client" and args.client_command == "inspect-credential":
        value = read_credential_file(args.path)
        emit({"ok": True, "client_id": value["client_id"], "endpoint": value.get("endpoint"), "token_present": bool(value["token"])})
        return 0
    if args.command == "owner":
        control = owner(paths)
        if args.owner_command == "status":
            emit(control.status())
        elif args.owner_command == "approve":
            emit(control.approve(args.ticket))
        elif args.owner_command == "deny":
            emit(control.deny(args.ticket))
        elif args.owner_command == "force-eject":
            emit(control.force_eject(args.ticket))
        else:
            emit(control.reconcile(args.ticket))
        return 0
    raise ConfigurationError("unsupported_command")


def main() -> int:
    try:
        return run()
    except ConfigurationError as exc:
        emit({"ok": False, "reason_code": exc.code})
        return 2
    except KeyboardInterrupt:
        emit({"ok": False, "reason_code": "interrupted"})
        return 130
    except Exception as exc:
        code = str(exc) if str(exc).replace("_", "").isalnum() and len(str(exc)) <= 96 else "operation_failed"
        emit({"ok": False, "reason_code": code})
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
