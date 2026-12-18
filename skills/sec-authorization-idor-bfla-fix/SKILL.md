---
name: sec-authorization-idor-bfla-fix
description: >-
  Use when: Reviewing API endpoints that accept resource IDs (UUIDs, integer IDs, slugs) in path, query, or request body. Detects and fixes Insecure Direct Object References (IDOR / BOLA) and Broken Function-Level Authorization (BFLA) across REST, GraphQL, and multi-tenant backend services. Produces: Centralized RBAC/ABAC authorization middleware or policy module. | Kích hoạt khi cần: Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend - Phát hiện và khắc phục triệt để lỗ hổng Insecure Direct Object References (IDOR/BOLA) và Broken Function-Level Authorization (BFLA) trên dịch vụ REST, GraphQL và multi-tenant..
---

# Eliminating Broken Object-Level Authorization (IDOR and BFLA) (Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-authorization-idor-bfla-fix`
> **VI Summary:** Phát hiện và khắc phục triệt để lỗ hổng Insecure Direct Object References (IDOR/BOLA) và Broken Function-Level Authorization (BFLA) trên dịch vụ REST, GraphQL và multi-tenant.

## 1. When to Use / Khi nào kích hoạt
- Reviewing API endpoints that accept resource IDs (UUIDs, integer IDs, slugs) in path, query, or request body.
- Auditing multi-tenant SaaS applications where users from Tenant A must never read or mutate Tenant B resources.
- Fixing penetration test findings related to privilege escalation or horizontal/vertical access control bypass.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Never trust client-supplied tenant_id, user_id, or role fields; always derive actor identity and tenant scope from the verified session or token.
- Enforce ownership and tenant scoping directly inside the data-access query (e.g., WHERE id = ? AND tenant_id = ?), not only in UI or controller conditionals.
- Treat UUIDs as non-secret identifiers; unpredictability is never a substitute for server-side authorization checks.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Endpoint & Resolver Inventory** | All routes, controllers, or RPC methods accepting object identifiers or performing privileged actions. |
| **RBAC / ABAC Policy Matrix** | Mapping of roles (owner, admin, member, viewer) to allowed actions and resource scopes. |
| **Data Model Relationships** | Foreign-key hierarchy linking resources to projects, organizations, or tenants. |
| **Auth Context Structure** | How userId, tenantId, and roles are attached to request context by auth middleware. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Catalog All Object and Function Access Points
  - List every endpoint performing CRUD, export, bulk update, or admin actions on user-owned or tenant-owned entities.
  - Flag nested resources (e.g., /orgs/:orgId/invoices/:invoiceId) where parent-child ownership could diverge.

### Step 2: Implement Centralized Authorization Guards
  - Create a reusable policy helper (e.g., authorize(actor, action, resource)) enforced before business logic executes.
  - Deny by default when no explicit allow rule matches the actor role and resource relationship.

### Step 3: Scope Database Queries to Actor and Tenant
  - Require tenantId/ownerId predicates on every repository find/update/delete call rather than fetching by ID first.
  - Return 404 Not Found (or uniform 403) consistently so unauthorized callers cannot probe whether an ID exists.

### Step 4: Protect Mass Assignment and Function-Level Actions
  - Use explicit DTO/schema allowlists for request bodies so callers cannot inject role, isAdmin, or tenantId fields.
  - Separate admin/internal routes onto dedicated middleware enforcing explicit role or scope claims.

### Step 5: Write Cross-Tenant and Role-Matrix Integration Tests
  - Test every endpoint with User A accessing User B resources, Tenant A accessing Tenant B resources, and Viewer invoking Admin mutations.
  - Verify bulk endpoints and background exports apply the exact same per-item authorization filter.

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Scoped Query Rule: SELECT * FROM resource WHERE id = :id AND tenant_id = :session_tenant_id (never rely on client-supplied tenant_id).
- Parent-Child Integrity: When an endpoint takes both parentId and childId, assert child.parentId === parentId AND actor has access to parentId.
- Zero-Trust Input Rule: Strip or reject unexpected fields in JSON payloads using strict schema validation (additionalProperties: false).

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Assuming switching from sequential integers to UUIDv4 prevents IDOR.
- [!] Checking authorization on GET endpoints while forgetting POST, PATCH, DELETE, or file-download endpoints.
- [!] Checking only that the user is logged in (authn) without verifying they own or belong to the target tenant (authz).

### Verification Checklist
- [ ] Centralized RBAC/ABAC authorization middleware or policy module.
- [ ] Tenant-scoped repository/ORM queries for all multi-tenant entities.
- [ ] Strict input DTOs preventing mass-assignment privilege escalation.
- [ ] Automated cross-tenant and cross-role authorization test suite passing in CI.
