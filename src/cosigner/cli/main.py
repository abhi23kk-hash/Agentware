"""First-run owner setup and explicit one-time approval CLI."""

from __future__ import annotations

import argparse
import os
from getpass import getpass
from typing import Sequence

from cosigner.approvals import ApprovalService
from cosigner.auth import OwnerAuthenticator, OwnerTokenError
from cosigner.state.database import open_verified_database
from cosigner.payments import PaymentExecutor, PaymentSandbox
from cosigner.state.control import ControlService


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cosigner")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("owner-init", help="create the first owner token; it is displayed once")
    commands.add_parser("owner-rotate", help="rotate the active owner token; the new token is displayed once")
    create = commands.add_parser("approval-create", help="create a hash-bound approval request for a bill")
    create.add_argument("bill_id")
    create.add_argument("--expires-in-seconds", type=int, default=900)
    approve = commands.add_parser("approval-approve", help="consume an approval once with the owner token")
    approve.add_argument("approval_id")
    check = commands.add_parser("approval-check", help="revalidate a consumed approval before execution")
    check.add_argument("approval_id")
    pay = commands.add_parser("payment-execute", help="execute an already consumed approval in the local fake-money sandbox")
    pay.add_argument("approval_id")
    pay.add_argument("--sandbox-url", default=os.environ.get("COSIGNER_SANDBOX_URL", "http://127.0.0.1:8788"))
    sandbox = commands.add_parser("sandbox-serve", help="run the loopback-only fake-money sandbox")
    sandbox.add_argument("--host", default="127.0.0.1")
    sandbox.add_argument("--port", type=int, default=8788)
    halt = commands.add_parser("halt", help="persistently stop new effects and report in-flight work")
    halt.add_argument("--reason", required=True)
    commands.add_parser("halt-finalize", help="mark halted after in-flight effects are resolved")
    resume = commands.add_parser("resume", help="resume from HALTED after an operator review")
    resume.add_argument("--reason", required=True)
    commands.add_parser("status", help="show persistent system control and effect counts")
    args = parser.parse_args(argv)

    conn, audit = open_verified_database()
    try:
        if args.command == "owner-init":
            credential = OwnerAuthenticator(conn, audit).create_initial_owner()
            print("Owner token (shown once; store it securely):")
            print(credential.token)
            return 0
        if args.command == "owner-rotate":
            confirmation = input("This replaces the active owner's token. Type ROTATE to continue: ")
            if confirmation != "ROTATE":
                parser.exit(2, "cosigner: owner token rotation cancelled\n")
            credential = OwnerAuthenticator(conn, audit).rotate_owner_token()
            print("New owner token (shown once; store it securely):")
            print(credential.token)
            return 0
        if args.command == "sandbox-serve":
            database_path = conn.execute("PRAGMA database_list").fetchone()[2]
            conn.close()
            with PaymentSandbox(database_path, args.host, args.port) as server:
                print(f"Fake-money sandbox listening at {server.base_url}; no real payment provider is configured.")
                server.thread.join()
            return 0
        if args.command == "payment-execute":
            result = PaymentExecutor(conn, audit, args.sandbox_url).execute(args.approval_id)
            print(f"Fake sandbox payment {result['payment_id']} state={result['state']} effect={result['effect_id']}")
            return 0
        control = ControlService(conn, audit)
        if args.command == "halt":
            print(control.request_halt(args.reason).model_dump_json(indent=2))
            return 0
        if args.command == "halt-finalize":
            print(control.finalize_halt().model_dump_json(indent=2))
            return 0
        if args.command == "resume":
            print(control.resume(args.reason).model_dump_json(indent=2))
            return 0
        if args.command == "status":
            print(control.report().model_dump_json(indent=2))
            return 0
        service = ApprovalService(conn, audit)
        token = getpass("Owner token: ")
        if args.command == "approval-create":
            grant = service.create(args.bill_id, token, expires_in_seconds=args.expires_in_seconds)
            print(f"Approval created: {grant.approval_id}")
            print(f"Expires at: {grant.expires_at}")
            print(f"Payload SHA-256: {grant.payload_sha256}")
        elif args.command == "approval-approve":
            grant = service.consume(args.approval_id, token)
            print(f"Approval consumed for bill {grant.bill_id}; no payment was executed.")
        elif args.command == "approval-check":
            grant = service.revalidate_for_execution(args.approval_id)
            print(f"Approval {grant.approval_id} is current and bound to bill {grant.bill_id}.")
        return 0
    except (OwnerTokenError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"cosigner: {exc}\n")
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
