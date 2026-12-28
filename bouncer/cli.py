"""The `bouncer` command."""
import argparse
import sys

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(prog="bouncer")
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("new-agent", help="create an agent key and its dashboard code")
    new.add_argument("name")
    new.add_argument("--folder", default=".keys")
    gateway = commands.add_parser("gateway", help="run the gateway beside your tools")
    gateway.add_argument("config", nargs="?", default="gateway.toml")
    cloud = commands.add_parser("cloud", help="run the hosted dashboard (Bouncer staff)")
    cloud.add_argument("--port", type=int, default=8600)
    cloud.add_argument("--database", default="cloud.db")
    cloud.add_argument("--local", action="store_true",
                       help="allow the login cookie over plain HTTP, for this computer only")
    args = parser.parse_args()

    if args.command == "new-agent":
        from .core.protocol import Rejected
        from .sdk import new_agent
        try:
            path, code = new_agent(args.name, args.folder)
        except Rejected:
            sys.exit("Use lowercase letters, numbers and hyphens for the agent name")
        except FileExistsError:
            sys.exit(f"{args.name} already has a key in {args.folder}; nothing was changed")
        print(f"Private key: {path}\nKeep it on this machine and out of source control.\n\n"
              f"Paste this code into the dashboard:\n{code}")
        return
    if args.command == "gateway":
        from .product.edge import from_settings
        app, port = from_settings(args.config)
    else:
        from .product.cloud import create_app
        app, port = create_app(args.database, secure_cookies=not args.local), args.port
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
