"""Create load-test tenants and write .state/state.json for the autocannon scripts.

Each tenant is a real account, organization, project, ingestion key and personal access
token, so the load goes through the same authentication, quotas and isolation as customers.
Organizations are moved to a higher plan directly in the metadata database (there is no
customer API for plan changes), so this script needs the same LOGSPHERE_DATABASE_URL and
LOGSPHERE_SECRET_KEY as the running services.

    uv run --no-sync python scripts/loadtest/setup_accounts.py --tenants 4 --plan enterprise
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

STATE_DIR = Path(__file__).resolve().parent / ".state"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def check(response: httpx.Response, what: str) -> dict:
    if response.is_error:
        sys.exit(f"{what} failed: HTTP {response.status_code} {response.text[:300]}")
    return response.json() if response.content else {}


async def set_plans(org_ids: list[str], plan: str) -> None:
    from uuid import UUID

    from sqlalchemy import update

    from logsphere.common.config import Settings
    from logsphere.control_plane.db import Database
    from logsphere.control_plane.tables import Organization

    settings = Settings()
    db = Database(settings.database_url)
    try:
        async with db.transaction() as session:
            for org_id in org_ids:
                await session.execute(
                    update(Organization).where(Organization.id == UUID(org_id)).values(plan_id=plan)
                )
    finally:
        await db.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--tenants", type=int, default=4, help="accounts to create (registration allows about 20 per hour per address)")
    parser.add_argument("--plan", default="enterprise", choices=["free", "developer", "business", "enterprise"])
    parser.add_argument("--control", default="http://127.0.0.1:8000")
    parser.add_argument("--ingestion", default="http://127.0.0.1:8001")
    parser.add_argument("--query", default="http://127.0.0.1:8002")
    parser.add_argument("--alerting", default="http://127.0.0.1:8003")
    parser.add_argument("--allow-remote", action="store_true", help="allow non-local targets (never use against production)")
    args = parser.parse_args()

    for url in (args.control, args.ingestion, args.query, args.alerting):
        if urlparse(url).hostname not in LOOPBACK and not args.allow_remote:
            sys.exit(f"{url} is not a local address; refusing. Use --allow-remote only for a test system you own.")
    if not 1 <= args.tenants <= 10:
        sys.exit("--tenants must be 1 to 10 (registration is throttled per client address)")

    tenants = []
    with httpx.Client(timeout=30, trust_env=False) as http:
        for index in range(args.tenants):
            email = f"load-{index}-{secrets.token_hex(3)}@example.com"
            password = secrets.token_urlsafe(24)
            check(http.post(f"{args.control}/v1/auth/register", json={"email": email, "password": password}), "register")
            tokens = check(http.post(f"{args.control}/v1/auth/login", json={"email": email, "password": password}), "login")
            auth = {"Authorization": f"Bearer {tokens['access_token']}"}
            org = check(http.post(f"{args.control}/v1/organizations", json={"name": f"load-{index}"}, headers=auth), "organization")
            project = check(
                http.post(f"{args.control}/v1/projects", json={"organization_id": org["id"], "name": "load"}, headers=auth),
                "project",
            )
            key = check(http.post(f"{args.control}/v1/projects/{project['id']}/api-keys", json={"name": "load"}, headers=auth), "api key")
            pat = check(
                http.post(
                    f"{args.control}/v1/personal-access-tokens",
                    json={"name": "load", "organization_id": org["id"], "role_cap": "admin", "expires_in_days": 1},
                    headers=auth,
                ),
                "personal access token",
            )
            tenants.append(
                {
                    "email": email,
                    "password": password,
                    "org_id": org["id"],
                    "project_id": project["id"],
                    "ingest_key": key["key"],
                    "pat": pat.get("token") or pat.get("secret") or pat.get("key"),
                }
            )
            print(f"tenant {index + 1}/{args.tenants} created")

    asyncio.run(set_plans([t["org_id"] for t in tenants], args.plan))
    print(f"organizations moved to plan: {args.plan}")

    STATE_DIR.mkdir(exist_ok=True)
    state = {
        "urls": {"control": args.control, "ingestion": args.ingestion, "query": args.query, "alerting": args.alerting},
        "plan": args.plan,
        "tenants": tenants,
    }
    path = STATE_DIR / "state.json"
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"wrote {path} (contains credentials: local use only, git-ignored)")


if __name__ == "__main__":
    main()
