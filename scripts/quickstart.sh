#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="154"
SKILL_SLUG="sec-authorization-idor-bfla-fix"
REPO_URL="https://github.com/vbc-official/sec-authorization-idor-bfla-fix.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Endpoint & Resolver Inventory" "All routes, controllers, or RPC methods accepting object identifiers or performing privileged actions."
  printf '  - %s: %s\n' "RBAC / ABAC Policy Matrix" "Mapping of roles (owner, admin, member, viewer) to allowed actions and resource scopes."
  printf '  - %s: %s\n' "Data Model Relationships" "Foreign-key hierarchy linking resources to projects, organizations, or tenants."
  printf '  - %s: %s\n' "Auth Context Structure" "How userId, tenantId, and roles are attached to request context by auth middleware."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Centralized RBAC/ABAC authorization middleware or policy module."
  printf '%s\n' "2. [ ] Tenant-scoped repository/ORM queries for all multi-tenant entities."
  printf '%s\n' "3. [ ] Strict input DTOs preventing mass-assignment privilege escalation."
  printf '%s\n' "4. [ ] Automated cross-tenant and cross-role authorization test suite passing in CI."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --playbook)
    printf 'Workflow Playbook for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. Catalog All Object and Function Access Points"
  printf '   - %s\n' "List every endpoint performing CRUD, export, bulk update, or admin actions on user-owned or tenant-owned entities."
  printf '   - %s\n' "Flag nested resources (e.g., /orgs/:orgId/invoices/:invoiceId) where parent-child ownership could diverge."
  printf '%s\n' "2. Implement Centralized Authorization Guards"
  printf '   - %s\n' "Create a reusable policy helper (e.g., authorize(actor, action, resource)) enforced before business logic executes."
  printf '   - %s\n' "Deny by default when no explicit allow rule matches the actor role and resource relationship."
  printf '%s\n' "3. Scope Database Queries to Actor and Tenant"
  printf '   - %s\n' "Require tenantId/ownerId predicates on every repository find/update/delete call rather than fetching by ID first."
  printf '   - %s\n' "Return 404 Not Found (or uniform 403) consistently so unauthorized callers cannot probe whether an ID exists."
  printf '%s\n' "4. Protect Mass Assignment and Function-Level Actions"
  printf '   - %s\n' "Use explicit DTO/schema allowlists for request bodies so callers cannot inject role, isAdmin, or tenantId fields."
  printf '   - %s\n' "Separate admin/internal routes onto dedicated middleware enforcing explicit role or scope claims."
  printf '%s\n' "5. Write Cross-Tenant and Role-Matrix Integration Tests"
  printf '   - %s\n' "Test every endpoint with User A accessing User B resources, Tenant A accessing Tenant B resources, and Viewer invoking Admin mutations."
  printf '   - %s\n' "Verify bulk endpoints and background exports apply the exact same per-item authorization filter."
    printf '\nRules & Guardrails:\n'
  printf '  * %s\n' "Scoped Query Rule: SELECT * FROM resource WHERE id = :id AND tenant_id = :session_tenant_id (never rely on client-supplied tenant_id)."
  printf '  * %s\n' "Parent-Child Integrity: When an endpoint takes both parentId and childId, assert child.parentId === parentId AND actor has access to parentId."
  printf '  * %s\n' "Zero-Trust Input Rule: Strip or reject unexpected fields in JSON payloads using strict schema validation (additionalProperties: false)."
    ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
