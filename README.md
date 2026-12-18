# Eliminating Broken Object-Level Authorization (IDOR and BFLA) (Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-authorization-idor-bfla-fix` | **License:** MIT

- **EN:** Detects and fixes Insecure Direct Object References (IDOR / BOLA) and Broken Function-Level Authorization (BFLA) across REST, GraphQL, and multi-tenant backend services.
- **VI:** **Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend** - Phát hiện và khắc phục triệt để lỗ hổng Insecure Direct Object References (IDOR/BOLA) và Broken Function-Level Authorization (BFLA) trên dịch vụ REST, GraphQL và multi-tenant.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Eliminating Broken Object-Level Authorization (IDOR and BFLA)** (**Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Reviewing API endpoints that accept resource IDs (UUIDs, integer IDs, slugs) in path, query, or request body.
- Auditing multi-tenant SaaS applications where users from Tenant A must never read or mutate Tenant B resources.
- Fixing penetration test findings related to privilege escalation or horizontal/vertical access control bypass.

**Sample Prompts (EN / VI):**
- *"Use `sec-authorization-idor-bfla-fix` to execute Eliminating Broken Object-Level Authorization (IDOR and BFLA) for my current project."*
- *"Áp dụng skill `sec-authorization-idor-bfla-fix` (Loại bỏ lỗ hổng phân quyền IDOR và BFLA trên Backend) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Eliminating Broken Object-Level Authorization (IDOR and BFLA)."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Never trust client-supplied tenant_id, user_id, or role fields; always derive actor identity and tenant scope from the verified session or token.
- Enforce ownership and tenant scoping directly inside the data-access query (e.g., WHERE id = ? AND tenant_id = ?), not only in UI or controller conditionals.
- Treat UUIDs as non-secret identifiers; unpredictability is never a substitute for server-side authorization checks.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Endpoint & Resolver Inventory** | All routes, controllers, or RPC methods accepting object identifiers or performing privileged actions. |
| **RBAC / ABAC Policy Matrix** | Mapping of roles (owner, admin, member, viewer) to allowed actions and resource scopes. |
| **Data Model Relationships** | Foreign-key hierarchy linking resources to projects, organizations, or tenants. |
| **Auth Context Structure** | How userId, tenantId, and roles are attached to request context by auth middleware. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Endpoint & Resolver Inventory": "<All routes, controllers, or RPC methods acceptin>",
  "RBAC / ABAC Policy Matrix": "<Mapping of roles (owner, admin, member, viewer) >",
  "Data Model Relationships": "<Foreign-key hierarchy linking resources to proje>",
  "Auth Context Structure": "<How userId, tenantId, and roles are attached to >"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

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

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Scoped Query Rule: SELECT * FROM resource WHERE id = :id AND tenant_id = :session_tenant_id (never rely on client-supplied tenant_id).
- Parent-Child Integrity: When an endpoint takes both parentId and childId, assert child.parentId === parentId AND actor has access to parentId.
- Zero-Trust Input Rule: Strip or reject unexpected fields in JSON payloads using strict schema validation (additionalProperties: false).

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Assuming switching from sequential integers to UUIDv4 prevents IDOR.
- [!] Checking authorization on GET endpoints while forgetting POST, PATCH, DELETE, or file-download endpoints.
- [!] Checking only that the user is logged in (authn) without verifying they own or belong to the target tenant (authz).

### Verification Checklist
- [ ] Centralized RBAC/ABAC authorization middleware or policy module.
- [ ] Tenant-scoped repository/ORM queries for all multi-tenant entities.
- [ ] Strict input DTOs preventing mass-assignment privilege escalation.
- [ ] Automated cross-tenant and cross-role authorization test suite passing in CI.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-authorization-idor-bfla-fix.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-authorization-idor-bfla-fix` (Windows) or `~/.gemini/config/plugins/sec-authorization-idor-bfla-fix` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-authorization-idor-bfla-fix/` into `.agents/skills/sec-authorization-idor-bfla-fix` or `.claude/skills/sec-authorization-idor-bfla-fix`.

### Repository Layout / Cấu trúc tệp
```text
sec-authorization-idor-bfla-fix/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-authorization-idor-bfla-fix/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
