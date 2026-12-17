"""Keycloak 24 Admin REST adapter for Organisation Admin user provisioning and suspension."""
from __future__ import annotations

import os
import time
from typing import Any

import httpx


class KeycloakAccountExistsError(Exception):
    """Raised when a caller may not overwrite credentials on a pre-existing identity account."""


class KeycloakUserSync:
    """Syncs tenant users and active/suspended state with Keycloak 24 Admin REST API (:8443)."""

    def __init__(
        self,
        server_url: str | None = None,
        realm: str | None = None,
        admin_user: str | None = None,
        admin_password: str | None = None,
        enabled: bool | None = None,
        transport: httpx.BaseTransport | None = None,
        bi_enabled: bool | None = None,
    ) -> None:
        self.server_url = (server_url or os.getenv("KEYCLOAK_SERVER_URL") or "http://localhost:8443").rstrip("/")
        self.realm = realm or os.getenv("KEYCLOAK_REALM") or "Agento"
        self.admin_user = admin_user or os.getenv("KEYCLOAK_ADMIN_USER") or "admin"
        self.admin_password = admin_password or os.getenv("KEYCLOAK_ADMIN_PASSWORD") or "admin"
        if enabled is not None:
            self.enabled = enabled
        else:
            self.enabled = os.getenv("KEYCLOAK_ADMIN_ENABLED", "false").lower() == "true"
        self._transport = transport
        self._idp_cache: tuple[float, dict[str, bool]] | None = None

        # Optional secondary BI Keycloak target (:8444 / agentonex-business)
        if bi_enabled is not None:
            self.bi_enabled = bi_enabled
        else:
            self.bi_enabled = (
                self.enabled
                and self._transport is None
                and os.getenv("BI_KEYCLOAK_ADMIN_ENABLED", "false").lower() == "true"
            )
        self.bi_server_url = (os.getenv("BI_KEYCLOAK_SERVER_URL") or "http://localhost:8444").rstrip("/")
        self.bi_realm = os.getenv("BI_KEYCLOAK_REALM") or "agentonex-business"
        self.bi_admin_user = os.getenv("BI_KEYCLOAK_ADMIN_USER") or "admin"
        self.bi_admin_password = os.getenv("BI_KEYCLOAK_ADMIN_PASSWORD") or "admin"

    def _sync_bi_user(
        self,
        *,
        email: str,
        first_name: str = "",
        last_name: str = "",
        enabled: bool = True,
        password: str | None = None,
        temporary_password: bool = False,
    ) -> None:
        """Best-effort mirror of user/password/enabled state to BI Keycloak (:8444)."""
        if not self.bi_enabled:
            return
        try:
            bi_kc = KeycloakUserSync(
                server_url=self.bi_server_url,
                realm=self.bi_realm,
                admin_user=self.bi_admin_user,
                admin_password=self.bi_admin_password,
                enabled=True,
                bi_enabled=False,
            )
            if password is not None:
                bi_kc.set_user_password(
                    email=email,
                    new_password=password,
                    first_name=first_name,
                    last_name=last_name,
                    temporary=temporary_password,
                )
            else:
                bi_kc.upsert_user(
                    email=email,
                    first_name=first_name or email.split("@")[0],
                    last_name=last_name or "Member",
                    enabled=enabled,
                )
        except Exception:  # noqa: BLE001
            pass

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=8.0, transport=self._transport)

    def _get_admin_token(self, client: httpx.Client) -> str:
        token_url = f"{self.server_url}/realms/master/protocol/openid-connect/token"
        resp = client.post(
            token_url,
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": self.admin_user,
                "password": self.admin_password,
            },
        )
        resp.raise_for_status()
        return str(resp.json()["access_token"])

    def upsert_user(
        self,
        email: str,
        first_name: str,
        last_name: str,
        enabled: bool = True,
        password: str | None = None,
        temporary_password: bool = False,
        update_existing: bool = True,
    ) -> dict[str, Any]:
        """Create or update user in Keycloak realm when live sync is enabled.

        With ``update_existing=False`` a pre-existing account is only linked (its id is returned) and is
        never modified: no profile, enabled-flag, or password changes. Requesting a password for such an
        account raises ``KeycloakAccountExistsError`` so tenant admins cannot take over identities that
        belong to other organisations or the platform.
        """
        if not self.enabled:
            return {"status": "skipped_disabled", "keycloak_user_id": None}

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            users_url = f"{self.server_url}/admin/realms/{self.realm}/users"

            lookup = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
            lookup.raise_for_status()
            matches = lookup.json()
            if matches and not update_existing:
                if password:
                    raise KeycloakAccountExistsError(
                        f"An AgentoNex account already exists for '{email}'. Its password cannot be set by an "
                        "organisation admin. Add or invite the member without a password; they keep signing in "
                        "with their existing credentials."
                    )
                return {"status": "linked_existing", "keycloak_user_id": str(matches[0]["id"])}
            user_body: dict[str, Any] = {
                "email": email,
                "username": email,
                "firstName": first_name,
                "lastName": last_name,
                "enabled": enabled,
                "emailVerified": True,
            }
            if password:
                user_body["credentials"] = [
                    {"type": "password", "value": password, "temporary": temporary_password}
                ]
                if temporary_password:
                    user_body["requiredActions"] = ["UPDATE_PASSWORD"]

            if matches:
                kc_id = str(matches[0]["id"])
                upd_body = dict(user_body)
                upd_body.pop("credentials", None)
                upd = client.put(f"{users_url}/{kc_id}", headers=headers, json=upd_body)
                upd.raise_for_status()
                if password:
                    reset = client.put(
                        f"{users_url}/{kc_id}/reset-password",
                        headers=headers,
                        json={"type": "password", "value": password, "temporary": temporary_password},
                    )
                    reset.raise_for_status()
                self._sync_bi_user(
                    email=email,
                    first_name=first_name,
                    last_name=last_name,
                    enabled=enabled,
                    password=password,
                    temporary_password=temporary_password,
                )
                return {"status": "updated", "keycloak_user_id": kc_id}

            created = client.post(users_url, headers=headers, json=user_body)
            created.raise_for_status()
            location = created.headers.get("Location", "")
            kc_id = location.rstrip("/").split("/")[-1] if location else ""
            if not kc_id:
                retry = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
                retry.raise_for_status()
                retry_matches = retry.json()
                kc_id = str(retry_matches[0]["id"]) if retry_matches else ""
            self._sync_bi_user(
                email=email,
                first_name=first_name,
                last_name=last_name,
                enabled=enabled,
                password=password,
                temporary_password=temporary_password,
            )
            return {"status": "created", "keycloak_user_id": kc_id or None}

    def find_user(self, email: str) -> dict[str, Any] | None:
        """Return ``{id, enabled, required_actions}`` for the realm account with this email, or None."""
        if not self.enabled:
            return None
        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            users_url = f"{self.server_url}/admin/realms/{self.realm}/users"
            lookup = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
            lookup.raise_for_status()
            matches = lookup.json()
            if not matches:
                return None
            first = matches[0]
            return {
                "id": str(first["id"]),
                "enabled": bool(first.get("enabled", True)),
                "required_actions": list(first.get("requiredActions") or []),
            }

    def set_user_password(
        self,
        email: str,
        new_password: str,
        *,
        first_name: str = "",
        last_name: str = "",
        temporary: bool = False,
    ) -> dict[str, Any]:
        """Set or reset a user's permanent password in Keycloak and clear temporary UPDATE_PASSWORD action."""
        if not self.enabled:
            return {"status": "skipped_disabled", "keycloak_user_id": None}

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            users_url = f"{self.server_url}/admin/realms/{self.realm}/users"
            lookup = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
            lookup.raise_for_status()
            matches = lookup.json()
            if not matches:
                return self.upsert_user(
                    email=email,
                    first_name=first_name or email.split("@")[0],
                    last_name=last_name or "User",
                    enabled=True,
                    password=new_password,
                    temporary_password=temporary,
                )

            kc_id = str(matches[0]["id"])
            reset = client.put(
                f"{users_url}/{kc_id}/reset-password",
                headers=headers,
                json={"type": "password", "value": new_password, "temporary": temporary},
            )
            reset.raise_for_status()
            if not temporary:
                actions = [a for a in (matches[0].get("requiredActions") or []) if a != "UPDATE_PASSWORD"]
                upd = client.put(
                    f"{users_url}/{kc_id}",
                    headers=headers,
                    json={"requiredActions": actions, "emailVerified": True, "enabled": True},
                )
                upd.raise_for_status()
            self._sync_bi_user(
                email=email,
                first_name=first_name,
                last_name=last_name,
                enabled=True,
                password=new_password,
                temporary_password=temporary,
            )
            return {"status": "password_updated", "keycloak_user_id": kc_id}

    def set_user_enabled(
        self,
        keycloak_user_id: str | None,
        enabled: bool,
        *,
        email: str | None = None,
    ) -> dict[str, Any]:
        """Enable or disable a Keycloak account immediately across Agento (:8443) and BI (:8444)."""
        if not self.enabled or not keycloak_user_id:
            return {"status": "skipped_disabled", "enabled": enabled}

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            url = f"{self.server_url}/admin/realms/{self.realm}/users/{keycloak_user_id}"
            resp = client.put(url, headers=headers, json={"enabled": enabled})
            resp.raise_for_status()

        if self.bi_enabled and email:
            try:
                bi_kc = KeycloakUserSync(
                    server_url=self.bi_server_url,
                    realm=self.bi_realm,
                    admin_user=self.bi_admin_user,
                    admin_password=self.bi_admin_password,
                    enabled=True,
                    bi_enabled=False,
                )
                with bi_kc._client() as bclient:
                    btok = bi_kc._get_admin_token(bclient)
                    bh = {"Authorization": f"Bearer {btok}", "Content-Type": "application/json"}
                    burl = f"{bi_kc.server_url}/admin/realms/{bi_kc.realm}/users"
                    blookup = bclient.get(burl, headers=bh, params={"email": email, "exact": "true"})
                    if blookup.status_code == 200 and blookup.json():
                        b_uid = str(blookup.json()[0]["id"])
                        bclient.put(f"{burl}/{b_uid}", headers=bh, json={"enabled": enabled})
            except Exception:  # noqa: BLE001
                pass

        return {"status": "updated", "keycloak_user_id": keycloak_user_id, "enabled": enabled}

    def reset_user_totp(self, email: str) -> dict[str, Any]:
        """Clear OTP credentials in Keycloak and require CONFIGURE_TOTP on next SSO login."""
        if not self.enabled:
            return {"status": "skipped_disabled"}

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            users_url = f"{self.server_url}/admin/realms/{self.realm}/users"
            lookup = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
            lookup.raise_for_status()
            matches = lookup.json()
            if not matches:
                return {"status": "not_found"}

            user = matches[0]
            kc_id = str(user["id"])
            creds_resp = client.get(f"{users_url}/{kc_id}/credentials", headers=headers)
            creds_resp.raise_for_status()
            for cred in creds_resp.json():
                if cred.get("type") == "otp":
                    client.delete(f"{users_url}/{kc_id}/credentials/{cred['id']}", headers=headers).raise_for_status()

            actions = list(user.get("requiredActions") or [])
            if "CONFIGURE_TOTP" not in actions:
                actions.append("CONFIGURE_TOTP")
            client.put(
                f"{users_url}/{kc_id}",
                headers=headers,
                json={"requiredActions": actions},
            ).raise_for_status()
            return {"status": "totp_reset", "keycloak_user_id": kc_id}

    def delete_user(
        self,
        keycloak_user_id: str | None = None,
        *,
        email: str | None = None,
    ) -> dict[str, Any]:
        """Delete a user from Keycloak by ID or email."""
        if not self.enabled:
            return {"status": "skipped_disabled"}

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            users_url = f"{self.server_url}/admin/realms/{self.realm}/users"
            kc_id = keycloak_user_id
            if not kc_id and email:
                lookup = client.get(users_url, headers=headers, params={"email": email, "exact": "true"})
                lookup.raise_for_status()
                matches = lookup.json()
                if matches:
                    kc_id = str(matches[0]["id"])
            if not kc_id:
                return {"status": "not_found"}

            resp = client.delete(f"{users_url}/{kc_id}", headers=headers)
            if resp.status_code != 404:
                resp.raise_for_status()
            return {"status": "deleted", "keycloak_user_id": kc_id}

    def _live_idp_status(self) -> dict[str, bool]:
        """Inspect live Keycloak realm social IdP status (30s TTL cache) when not mocked."""
        env_google = bool(
            (os.getenv("KEYCLOAK_GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_CLIENT_ID") or "").strip()
        )
        env_ms = bool(
            (os.getenv("KEYCLOAK_MICROSOFT_CLIENT_ID") or os.getenv("MICROSOFT_CLIENT_ID") or "").strip()
        )
        fallback = {"google": env_google, "microsoft": env_ms}
        if self._transport is not None or os.getenv("KEYCLOAK_CHECK_LIVE_IDPS", "true").lower() != "true":
            return fallback

        now = time.monotonic()
        if self._idp_cache is not None and (now - self._idp_cache[0]) < 30.0:
            return self._idp_cache[1]

        try:
            with httpx.Client(timeout=1.5) as client:
                tok_resp = client.post(
                    f"{self.server_url}/realms/master/protocol/openid-connect/token",
                    data={
                        "grant_type": "password",
                        "client_id": "admin-cli",
                        "username": self.admin_user,
                        "password": self.admin_password,
                    },
                )
                if tok_resp.status_code != 200:
                    return fallback
                token = str(tok_resp.json().get("access_token", ""))
                res = client.get(
                    f"{self.server_url}/admin/realms/{self.realm}/identity-provider/instances",
                    headers={"Authorization": f"Bearer {token}"},
                )
                if res.status_code != 200:
                    return fallback
                status_map = dict(fallback)
                for item in res.json():
                    alias = str(item.get("alias", ""))
                    if alias in status_map:
                        cfg = item.get("config") or {}
                        status_map[alias] = bool(item.get("enabled")) and bool(str(cfg.get("clientId", "")).strip())
                self._idp_cache = (now, status_map)
                return status_map
        except Exception:  # noqa: BLE001
            return fallback

    def oidc_metadata(self) -> dict[str, Any]:
        """Return public OIDC + social IdP (Google, Microsoft) metadata consumed by Portal /login."""
        client_id = os.getenv("KEYCLOAK_CLIENT_ID") or "agento-web"
        issuer = f"{self.server_url}/realms/{self.realm}"
        auth_endpoint = f"{issuer}/protocol/openid-connect/auth"
        idp_status = self._live_idp_status()
        return {
            "issuer": issuer,
            "realm": self.realm,
            "client_id": client_id,
            "auth_modes": ["OIDC_TOTP", "ENTERPRISE_SAML"],
            "authorization_endpoint": auth_endpoint,
            "saml_broker_url": auth_endpoint,
            "social_providers": [
                {
                    "alias": "google",
                    "label": "Continue with Google",
                    "configured": idp_status.get("google", False),
                    "callback_url": f"{issuer}/broker/google/endpoint",
                },
                {
                    "alias": "microsoft",
                    "label": "Continue with Microsoft",
                    "configured": idp_status.get("microsoft", False),
                    "callback_url": f"{issuer}/broker/microsoft/endpoint",
                },
            ],
        }

    def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        client_id: str | None = None,
    ) -> dict[str, Any]:
        """Exchange Keycloak OIDC authorization code (+ optional PKCE verifier) for tokens."""
        resolved_client = client_id or os.getenv("KEYCLOAK_CLIENT_ID") or "agento-web"
        client_secret = os.getenv("KEYCLOAK_CLIENT_SECRET", "")
        form_data: dict[str, str] = {
            "grant_type": "authorization_code",
            "client_id": resolved_client,
            "code": code,
            "redirect_uri": redirect_uri,
        }
        if client_secret:
            form_data["client_secret"] = client_secret
        if code_verifier:
            form_data["code_verifier"] = code_verifier

        token_url = f"{self.server_url}/realms/{self.realm}/protocol/openid-connect/token"
        with self._client() as client:
            resp = client.post(token_url, data=form_data)
            if resp.status_code in (400, 401):
                raise PermissionError("Authorization code exchange failed or expired.")
            resp.raise_for_status()
            return dict(resp.json())

    def authenticate_oidc(
        self,
        username: str,
        password: str,
        totp: str | None = None,
        client_id: str | None = None,
    ) -> dict[str, Any]:
        """Exchange Keycloak username/password + optional 6-digit TOTP code for OIDC tokens."""
        resolved_client = client_id or os.getenv("KEYCLOAK_CLIENT_ID") or "agento-web"
        client_secret = os.getenv("KEYCLOAK_CLIENT_SECRET", "")
        form_data: dict[str, str] = {
            "grant_type": "password",
            "scope": "openid",  # also returns an ID token, so sign-out can skip the Keycloak confirmation page
            "client_id": resolved_client,
            "username": username,
            "password": password,
        }
        if client_secret:
            form_data["client_secret"] = client_secret
        if totp:
            form_data["totp"] = totp.strip()

        token_url = f"{self.server_url}/realms/{self.realm}/protocol/openid-connect/token"
        with self._client() as client:
            resp = client.post(token_url, data=form_data)
            if resp.status_code in (400, 401):
                err_desc = ""
                try:
                    err_desc = str(resp.json().get("error_description") or "")
                except Exception:  # noqa: BLE001
                    err_desc = ""
                if "disabled" in err_desc.lower():
                    raise PermissionError("Your account is disabled. Contact your Organisation Admin.")
                raise PermissionError("Invalid credentials or TOTP authenticator code.")
            resp.raise_for_status()
            return dict(resp.json())

    def upsert_social_idp(
        self,
        *,
        alias: str,
        client_id: str,
        client_secret: str | None = None,
        enabled: bool = True,
        extra_config: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Create or update a social Identity Provider (google / microsoft) in Keycloak."""
        extra = {k: str(v).strip() for k, v in (extra_config or {}).items() if str(v or "").strip()}
        self._idp_cache = None
        if not self.enabled or self._transport is not None:
            return {"status": "skipped_disabled", "alias": alias}

        clean_alias = alias.strip().lower()
        clean_client_id = client_id.strip()
        effective_enabled = bool(enabled and clean_client_id)

        with self._client() as client:
            token = self._get_admin_token(client)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            idp_base = f"{self.server_url}/admin/realms/{self.realm}/identity-provider/instances"
            existing = client.get(f"{idp_base}/{clean_alias}", headers=headers)
            if existing.status_code == 200:
                body = dict(existing.json())
                cfg = dict(body.get("config") or {})
                if clean_client_id:
                    cfg["clientId"] = clean_client_id
                if client_secret and client_secret.strip():
                    cfg["clientSecret"] = client_secret.strip()
                cfg.setdefault("useJwksUrl", "true")
                cfg.update(extra)
                body["enabled"] = effective_enabled
                body["trustEmail"] = True
                body["config"] = cfg
                upd = client.put(f"{idp_base}/{clean_alias}", headers=headers, json=body)
                upd.raise_for_status()
            else:
                cfg = {"useJwksUrl": "true", "clientId": clean_client_id}
                if client_secret and client_secret.strip():
                    cfg["clientSecret"] = client_secret.strip()
                cfg.update(extra)
                create_body = {
                    "alias": clean_alias,
                    "providerId": clean_alias if clean_alias in ("google", "microsoft") else "oidc",
                    "enabled": effective_enabled,
                    "trustEmail": True,
                    "firstBrokerLoginFlowAlias": "first broker login",
                    "config": cfg,
                }
                created = client.post(idp_base, headers=headers, json=create_body)
                created.raise_for_status()

        if self.bi_enabled:
            try:
                bi_kc = KeycloakUserSync(
                    server_url=self.bi_server_url,
                    realm=self.bi_realm,
                    admin_user=self.bi_admin_user,
                    admin_password=self.bi_admin_password,
                    enabled=True,
                    bi_enabled=False,
                )
                bi_kc.upsert_social_idp(
                    alias=clean_alias,
                    client_id=clean_client_id,
                    client_secret=client_secret,
                    enabled=enabled,
                    extra_config=extra,
                )
            except Exception:  # noqa: BLE001
                pass

        return {"status": "synced", "alias": clean_alias, "enabled": effective_enabled}
