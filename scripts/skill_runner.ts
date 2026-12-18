import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
