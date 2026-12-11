# RBAC change log

## Phase 0 — security hotfixes (2026-12-08)

### API changes
| Endpoint / behaviour | Before | After |
|---|---|---|
| `GET /api/v1/edge/user-permissions` (platform-api) | No authentication | Requires header `X-Internal-Token` = `PLATFORM_INTERNAL_TOKEN`. 401 on wrong/missing token, 503 when the server has no token configured |
| `POST/PATCH /api/v1/org-admin/roles` | Accepted wildcards (`*:delete`, `knowledge:*`) | 422 for any code containing `*` or starting with `platform:` |
| `POST /api/v1/org-admin/roles/{role}/duplicate` | Copied built-in wildcards verbatim | Wildcards expanded to the concrete codes they cover |
| BI + Agento permission lookup | Failure fell back to local roles | 503 (fail closed) whenever `PLATFORM_INTERNAL_TOKEN` is set on the service |
| BI: invited non-admin user with empty tenant | Bound to the tenant of *any* first knowledge base (cross-org leak) | Bound only to the BI tenant whose `control_plane_tenant_id` equals the user's Control Plane org |
| BI: user unknown to Control Plane (enforcement on) | Fell back to local membership | 403 |

### Configuration (required for deploy)
Set the same random secret on **platform-api, agentonex-business and Agento backend**:
```
PLATFORM_INTERNAL_TOKEN=<openssl rand -hex 32>
PLATFORM_API_URL=http://<platform-api host>:8006   # BI + Agento
```
Without it on platform-api the permissions endpoint is closed (503); without it on BI/Agento they skip
Control Plane enforcement (standalone mode).

### Database migrations
- **agentonex-business** `b7c8d9e0f1a2` (revises `312213a32f29`): adds nullable, unique
  `business_tenants.control_plane_tenant_id`. Rollback: `alembic downgrade 312213a32f29`.
  After deploy, link each BI tenant to its organisation:
  `UPDATE business_tenants SET control_plane_tenant_id = '<platform tenants.id>' WHERE id = '<bi tenant id>';`
  Until linked, invited users of that org see only their own (empty) workspace — never another org's data.

### Known follow-ups (later phases)
- Unknown permission codes are still accepted: 81 of 151 codes enforced by Agento/BI are missing from
  `FIVE_LAYER_CRUDX_CATALOG`. `invalid_custom_role_permissions(known_only=True)` is switched on once the
  permission registry (Phase 2) lists them.
- Two platform-api migrations share the number `008`; renumbering lands with the Phase 2 migrations.

## Phase 2 — dynamic permission registry (2026-12-08)

### Model
`subdomain -> feature -> subfeature -> actions (+ resource types)`. Stable ids: subdomain `bi`, node
`bi.business_knowledge.knowledge`, action `view|create|edit|delete|execute|approve|configure|import|export|share|manage`
(or a feature-specific key). Each action maps to exactly one enforced permission code, so existing checks and stored
roles are unchanged. Schema and validation: `agentonex_authz.registry` (unknown fields, wildcards and `platform:`
codes are rejected).

### Manifests (owned by each service; update in the same change as any permission check)
| Subdomain | Layer | File |
|---|---|---|
| portal | LAYER_1 | `agentonex-platform-api/src/agentonex_platform_api/permission_manifests/portal.json` |
| observability | OBSERVABILITY | `agentonex-platform-api/src/agentonex_platform_api/permission_manifests/observability.json` |
| bi | LAYER_2 | `agentonex-business/app/permission_manifests/bi.json` |
| studio / execution / presentation | LAYER_3/4/5 | `Agento/apps/backend/app/permission_manifests/*.json` |

Seeded from the portal's catalog (a superset of the backend copy) plus 89 codes the services enforced but no
catalog listed. BI and Agento register theirs at startup (`agentonex_authz.registration`: background task, bounded
retries, no-op without `PLATFORM_INTERNAL_TOKEN`). platform-api registers its own two at startup.

### API changes
| Endpoint | Change |
|---|---|
| `POST /api/v1/registry/manifests` | **New.** Internal token. Registers/updates a manifest; idempotent (`changed: false` when identical); audited as `PERMISSION_MANIFEST_REGISTERED`. 422 on invalid manifest |
| `GET /api/v1/registry/manifests` | **New.** Tenant admin. Registered manifests with full feature trees |
| `GET /api/v1/org-admin/permissions-catalog` | Now built from the registry. Each layer carries `source: "registry"` or `"legacy"` (fallback while a layer is unregistered). Modules gain `node_id`, `category`, `operations` (all actions), `resource_types` |
| `POST/PATCH /api/v1/org-admin/roles` | Once **every** layer is registered, codes not declared by a manifest (or a built-in role) are rejected with 422 |
| Member create/update, bulk import, invitations | Role assignment checked by the shared matrix `agentonex_authz.role_assignment` (same rules Agento's `RoleAssignmentPolicy` now delegates to) |

### Database migrations
- **platform-api** `010_permission_registry.sql`: table `permission_registry_manifests` (global; readable by any
  role, writable only by the registration path). Rollback: `DROP TABLE IF EXISTS permission_registry_manifests;`
- The duplicate `008_*` numbering is left as is: renaming an applied migration breaks AGENTS.md §6.

### Rules
`AGENTS.md` §4 (Agento, agentonex-business) updated: per-tenant custom roles are allowed through the Control Plane,
with the safeguards above.

## Phase 3 — role builder (2026-12-08)

### Server (authoritative)
| Endpoint | Change |
|---|---|
| `POST/PATCH /api/v1/org-admin/roles` | **Parent/child rule enforced:** any action on a registered feature adds that feature's view permission (response returns the stored set) |
| `POST/PATCH /api/v1/org-admin/roles` | `resource_scopes` may only name resource types the registered layer declares (422 otherwise; unregistered layers unchecked) |
| Audit `ORG_ROLE_CREATED` / `ORG_ROLE_UPDATED` | Payload now includes `resource_scopes` |

### Portal role builder (`agentonex-portal/src/components/org-admin/CustomRoleModal.tsx`, `src/lib/org-admin/*`)
- Feature tree loaded from `GET /permissions-catalog` (registry); built-in catalog used only if the server is unreachable.
- "Layer Access" no longer grants anything (it used to grant full CRUDX on the whole layer). Turning it off clears the layer.
- Tri-state (all / partial / none) checkbox per feature group; per-row All / Some / Set.
- Non-CRUDX actions a subdomain declares (approve, export, clone, ...) are listed and grantable.
- Resource pickers come from the resource types each registered subdomain declares.
- Layers with more than 12 features start collapsed.
- Review step lists every granted feature and action by layer and group ("everything else is denied").

## Phase 4 — users, role assignment, effective permissions (2026-12-08)

### API changes
| Endpoint | Change |
|---|---|
| `GET /api/v1/org-admin/users/{user_id}/effective-permissions` | **New.** Tenant admin. Merged permissions, resource scopes, assigned/licensed/effective layers, `effective_status` (SUSPENDED if member or organisation is suspended), per-role breakdown, and a feature tree where every granted action lists the role(s) granting it. 404 for members of other organisations |
| `GET /api/v1/edge/user-permissions` | New optional `tenant_id` query param selects one organisation for members of several; response adds `memberships` (all of the user's organisations). Unknown/foreign `tenant_id` returns `found: false` |

### Internals
- `agentonex_authz.effective` is now the single resolver (`effective_access`, `merge_resource_scopes`) used by request
  auth, the Postgres and in-memory permission lookups, and the admin view — previously three copies.
- Portal: "View Effective Access" button on each member row (`EffectivePermissionsModal.tsx`).

### Not yet done
- BI and Agento do not pass `tenant_id` yet, so a member of several organisations is resolved to their most recent
  active membership in those services. Wiring that is part of Phase 5 (enforcement).

## Phase 5 — backend resource authorization (2026-12-08)

One shared check, `agentonex_authz.resource_access.resource_access_allowed`, is used by every subdomain:
- If there is no scope entry, or the mode is `ALL`, access is allowed.
- If the mode is `SELECTED`, the resource ID must be listed. If it isn't, the response is **404**, so the resource's existence is not revealed.
- `item_crudx` narrows which actions are allowed on one item. An action it excludes returns **403**.
- An unknown mode is denied.
- Admins bypass the check.

`effective.merge_resource_scopes` now keeps `item_crudx` when merging across roles. If any role grants an item without narrowing it, the narrowing is dropped.

Where it is enforced:
- **BI (LAYER_2):** `require_scoped_resources` is a router-level dependency on the routes that take these IDs:
  - knowledge bases and KB use cases (`knowledge_base_id`)
  - discovery sessions
  - opportunities
  - use cases
- **Agento LAYER_3:** `get_project_context` calls `_enforce_role_builder_project_scope`. Every project-scoped route depends on it.
- **Agento LAYER_5:** `GET` and `DELETE /dashboards/{id}` (the list route was already filtered).

Per-org lookup: BI sends `tenant_id` (from `tenants.control_plane_tenant_id`) to `/edge/user-permissions`. The cache key is `(email, tenant_id)`.

Revocation: subdomains cache control-plane permissions for at most **5 seconds**. A revoked role or suspended user loses access within that window. It is not instant; event-driven invalidation would be needed for that.

Known gaps:
- Agento does not yet send `tenant_id` for users in several orgs.
- L1 (portal) permissions are not in the wizard.
- A missing scope entry means `ALL`.

## Phase 6 — frontend permission context (2026-12-08)

The existing route gating was reused, not rebuilt. Each web app already has one permission table, `ROUTE_RULES` in `lib/permissions.ts`, which drives the sidebar, the page guard and the "View only" badge.

Added:
- **API:** `GET /auth/me` in BI and Agento now also returns `resource_scopes`, the user's merged role-builder scopes from the control plane. This is an additive field.
- **`canOnResource(scopes, layer, type, id, action)`** in both `lib/permissions.ts` files. It is a TypeScript copy of `agentonex_authz.resource_access`, kept in step by hand; there is no shared TypeScript package.
  - BI: available as the `useCanOnResource(type, id, action)` hook.
  - Agento: available as `useAccess().canOnResource(...)`.
- **Per-item buttons:**
  - BI knowledge-base edit, archive, restore and delete are hidden when the item's scope excludes the action.
  - Agento project edit, archive, restore and delete likewise.
- **Consistency tests**, `test_frontend_route_codes.py` in each backend: every screen in `ROUTE_RULES` must be openable by at least one code in the registry, otherwise no custom role could open it. BI `/settings` is deliberately admin-only.

The UI only follows the API; every API still enforces its own check. Revoked access disappears from the UI on the next `/auth/me` refresh, which is up to 30 seconds in Agento and at the next sign-in or refresh in BI. The API itself denies within 5 seconds.

## Phase 7 — scenario testing (2026-12-08)

The spec's ten scenarios are in `tests/test_rbac_scenarios.py`. Each test drives the real admin APIs, then passes the `/edge/user-permissions` answer (which BI and Agento fetch) to the shared checks those services use to enforce.

| # | Scenario | Result | Where it is tested |
|---|---|---|---|
| 1 | Admin invites a user | Pass | `test_rbac_scenarios` (invite → accept → lookup) |
| 2 | Role limited to Business Intelligence | Pass | `allowed_layers == ["LAYER_2"]` |
| 3 | Dashboard and Projects on; Reports and Analytics off | Pass | feature codes allowed and denied |
| 4 | Only Project A and Project B | Pass | A editable, B read-only (`item_crudx`) |
| 5 | Project C by direct URL or API is denied | Pass | shared check denies; BI `test_scoped_resources`; Agento `test_role_builder_resource_scope` (404) |
| 6 | Disabled feature stops working | Pass, within 5 s | control plane: next lookup; BI `test_revocation_is_seen_once_the_cache_expires` |
| 7 | New feature reaches the role builder | Pass | manifest v2 → catalog node → role saves with the new code |
| 8 | Other organisation's resources are denied | Pass | no membership in org B; B's admin can't see A's user or assign A's role; BI/Agento cross-tenant tests |
| 9 | Removing a role revokes what only it granted | Pass | permissions and project scopes go; another role's grant stays |
| 10 | Select All, Clear All, partial, parent-child | Pass | server: child action adds its view on save; UI helpers checked against the real catalog (portal has no test runner) |

Regression runs:
- platform-api: 70 passed, 5 skipped.
- `agentonex-authz`: 63 passed.
- BI: 367 passed; the only new failure is the already-flaky opportunity test.
- Agento security suite: 267 passed, no new failures.

Not tested:
- the services running together (Docker stack)
- the UI in a browser
- Agento's lookups for users in several organisations; it still sends no `tenant_id`, and its cache key is the email only

## Follow-up — Agento multi-organisation lookup (2026-12-09)

Problem: Agento asked `/edge/user-permissions` by email only. For a member of several organisations the Control Plane answered with their most recent active membership, so one organisation's role could apply while working in another organisation's tenant. The cache key was the email only.

Fix (Agento, mirrors the BI change):
- **Migration `0024_tenant_cp_link`:** adds nullable, unique `tenants.control_plane_tenant_id`. Existing tenants are unchanged. **Not applied anywhere yet.** To enable the fix for a tenant, set that column to the organisation's Control Plane ID.
- `_fetch_control_plane_permissions(email, cp_tenant_id)` sends the organisation and caches per `(email, organisation)`.
- `get_current_user_context` records the tenant's organisation on the request. `/auth/me`, the integrations router and the approval router pass it on.
- If the tenant is linked to an organisation and the user has memberships, but none in it, the request is refused with 403. It does not fall back to local roles or to another organisation's permissions.
- Tenants without a link keep the previous behaviour.

Tests: `tests/security/test_control_plane_fail_closed.py` (per-organisation lookup and cache, unlinked tenant, non-member refused).

## Follow-up — role builder redesign (2026-12-09)

The create/edit role dialog in the portal (`agentonex-portal`) is now one screen instead of an 8-step wizard. The permission, scope and save logic is unchanged; the API contract is unchanged.

- **Layout:** name, description and "Start from" (built-in role template) across the top; a layer list on the left; the chosen layer's features in the middle; a live role summary on the right. Save is always available once the role has a name and at least one permission.
- **Actions in words:** View, Create, Edit, Delete, Run and each subdomain's own actions (Approve, Publish…) are toggle pills on the feature row. The old C/R/U/D/X letters and the hidden "expand" row are gone.
- **Selection:** a tick box per feature and per category (all, some, none); "Set all to" View only, View & edit, Everything, Nothing; search across features and actions.
- **Limit to specific items:** optional section per layer. Choose All or Only selected for each resource type, tick the items, and set what the role may do with each one. Warns when "Only selected" has no items.
- **Start from a template:** the built-in role picker was in the code but not reachable; it is now on the form.
- Files: `CustomRoleModal.tsx`, new `RoleBuilderParts.tsx`, `org-admin.css` (new `rb-` styles; unused wizard styles removed).

Checked: type-check, lint, production build, the helper logic against the real catalog, and screenshots of the new screen. Not tested: clicking through it in a browser.

## Follow-up — role builder: one page per layer, one feature at a time (2026-12-09)

Each layer is its own page (the layer list on the left). On a layer page the main features are listed (for BI: Business Knowledge, Discovery & Assessments, Use Cases ROI & Roadmaps, Skills & Execution Handoff, General). Choosing one shows only its sub-features and their permissions, each named in full from the subdomain's manifest (for example "Create KBs & upload docs", with its action and code underneath). Nothing from another layer or feature is shown on the same page.

- **Select all / Clear / Reset:** for the whole layer (View only, View & edit, Select all, Clear, Reset) and for the open feature. Reset puts back what the role had when the editor opened; for a new role it clears.
- **Limit to specific items:** an optional entry at the bottom of each layer's feature list, with its own "Reset all to All".
- **Search** filters the feature list and the permissions.
- **Wording:** permission names come from the manifest descriptions. Rewording one means editing that service's `permission_manifests/*.json`, not the portal.
- Files: `CustomRoleModal.tsx`, `RoleBuilderParts.tsx` (`SubFeatureCard`), `permissions.ts` (`resetModulesTo`), `org-admin.css`.

## Role builder: full-page wizard

The role builder (portal) is now a full-screen wizard: role details, one page per licensed layer, then review.
The layer list, identity row and live summary sidebar were removed; the summary is the review page. Layers the
organisation has not licensed get no page. UI only: saved payload and APIs are unchanged.

## UI test of the role builder: fixes

- Portal: a role's layers now come from the page the permission was ticked on, not from the code prefix. Layers share
  codes (`knowledge:*`), so a Studio-only knowledge role was saved with BI access and no Studio access. Roles created
  before this fix may carry the wrong layer: open each, check its layers and save.
- Effective-access view: a create-only role was shown as having Edit (alias `<resource>:write`). Display only;
  enforcement was already correct. Disabled layers now show a note instead of an action list.

## Untested areas and item limits

- Builder: "Start from" a built-in role with wildcard grants could not be saved; wildcards are now expanded.
- UI/API tested: all built-in templates, duplicate, delete (refused while an invitation uses the role), invite and
  accept, bulk import (CSV text, CSV file, xlsx).
- Agento `core/item_scopes.py` enforces item limits for workflows, tools, skills, models, provider types and
  environments. Its import of `app.agent` from `app.core` was replaced by a registered lookup.
- Open: Portal (Layer 1) permissions are not grantable; admin routes require the tenant admin.
