#!/usr/bin/env python3
"""Python runner and input validator for sec-authorization-idor-bfla-fix."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "154",
  "slug": "sec-authorization-idor-bfla-fix",
  "title": "Eliminating Broken Object-Level Authorization (IDOR and BFLA)",
  "description": "Detects and fixes Insecure Direct Object References (IDOR / BOLA) and Broken Function-Level Authorization (BFLA) across REST, GraphQL, and multi-tenant backend services.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Endpoint & Resolver Inventory",
      "detail": "All routes, controllers, or RPC methods accepting object identifiers or performing privileged actions."
    },
    {
      "field": "RBAC / ABAC Policy Matrix",
      "detail": "Mapping of roles (owner, admin, member, viewer) to allowed actions and resource scopes."
    },
    {
      "field": "Data Model Relationships",
      "detail": "Foreign-key hierarchy linking resources to projects, organizations, or tenants."
    },
    {
      "field": "Auth Context Structure",
      "detail": "How userId, tenantId, and roles are attached to request context by auth middleware."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Catalog All Object and Function Access Points",
      "actions": [
        "List every endpoint performing CRUD, export, bulk update, or admin actions on user-owned or tenant-owned entities.",
        "Flag nested resources (e.g., /orgs/:orgId/invoices/:invoiceId) where parent-child ownership could diverge."
      ]
    },
    {
      "stepTitle": "Implement Centralized Authorization Guards",
      "actions": [
        "Create a reusable policy helper (e.g., authorize(actor, action, resource)) enforced before business logic executes.",
        "Deny by default when no explicit allow rule matches the actor role and resource relationship."
      ]
    },
    {
      "stepTitle": "Scope Database Queries to Actor and Tenant",
      "actions": [
        "Require tenantId/ownerId predicates on every repository find/update/delete call rather than fetching by ID first.",
        "Return 404 Not Found (or uniform 403) consistently so unauthorized callers cannot probe whether an ID exists."
      ]
    },
    {
      "stepTitle": "Protect Mass Assignment and Function-Level Actions",
      "actions": [
        "Use explicit DTO/schema allowlists for request bodies so callers cannot inject role, isAdmin, or tenantId fields.",
        "Separate admin/internal routes onto dedicated middleware enforcing explicit role or scope claims."
      ]
    },
    {
      "stepTitle": "Write Cross-Tenant and Role-Matrix Integration Tests",
      "actions": [
        "Test every endpoint with User A accessing User B resources, Tenant A accessing Tenant B resources, and Viewer invoking Admin mutations.",
        "Verify bulk endpoints and background exports apply the exact same per-item authorization filter."
      ]
    }
  ],
  "rules": [
    "Scoped Query Rule: SELECT * FROM resource WHERE id = :id AND tenant_id = :session_tenant_id (never rely on client-supplied tenant_id).",
    "Parent-Child Integrity: When an endpoint takes both parentId and childId, assert child.parentId === parentId AND actor has access to parentId.",
    "Zero-Trust Input Rule: Strip or reject unexpected fields in JSON payloads using strict schema validation (additionalProperties: false)."
  ],
  "pitfalls": [
    "Assuming switching from sequential integers to UUIDv4 prevents IDOR.",
    "Checking authorization on GET endpoints while forgetting POST, PATCH, DELETE, or file-download endpoints.",
    "Checking only that the user is logged in (authn) without verifying they own or belong to the target tenant (authz)."
  ],
  "checklist": [
    "Centralized RBAC/ABAC authorization middleware or policy module.",
    "Tenant-scoped repository/ORM queries for all multi-tenant entities.",
    "Strict input DTOs preventing mass-assignment privilege escalation.",
    "Automated cross-tenant and cross-role authorization test suite passing in CI."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
