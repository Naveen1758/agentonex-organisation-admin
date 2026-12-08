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
