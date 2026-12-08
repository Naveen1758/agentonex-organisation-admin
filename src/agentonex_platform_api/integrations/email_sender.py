"""SMTP Email delivery adapter for Organisation Invitations and Test Diagnostics."""
from __future__ import annotations

import html
import logging
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Callable

logger = logging.getLogger(__name__)


def build_invitation_email_html(
    *,
    invite_url: str,
    org_name: str,
    roles: list[str],
    allowed_layers: list[str],
    password_mode: str,
) -> str:
    """Build Brand-Flame invitation HTML email. Never includes any plaintext password."""
    safe_org = html.escape(org_name or "your organisation")
    safe_url = html.escape(invite_url, quote=True)
    roles_label = ", ".join(html.escape(r) for r in roles) or "Member"
    layers_label = ", ".join(html.escape(l) for l in allowed_layers) or "LAYER_1"
    extra_note = (
        "Your Organisation Admin set a temporary initial password. Please use the link below to "
        "set your permanent password and activate your account (or sign in with SSO)."
        if password_mode == "ADMIN_INITIAL"
        else "Click below to create your password or sign in with Google, Microsoft, or Enterprise SSO."
    )
    return f"""
    <html>
      <body style="font-family: Inter, Arial, sans-serif; background:#f8fafc; margin:0; padding:32px 16px; color:#0f172a;">
        <div style="max-width:580px; margin:0 auto; background:#ffffff; border:1px solid #e2e8f0; border-radius:14px; overflow:hidden;">
          <div style="background:linear-gradient(90deg, #f97316 0%, #ea580c 65%, #dc2626 100%); padding:24px 28px; color:#ffffff;">
            <div style="font-size:12px; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; opacity:0.9;">
              AgentoNex Workspace Invitation
            </div>
            <h1 style="margin:6px 0 0; font-size:22px; font-weight:800;">Join {safe_org}</h1>
          </div>
          <div style="padding:28px;">
            <p style="margin:0 0 14px; font-size:14.5px; line-height:1.6; color:#334155;">
              You have been invited to join <strong>{safe_org}</strong> on AgentoNex.
            </p>
            <div style="background:#fff7ed; border:1px solid #fed7aa; border-radius:10px; padding:14px 16px; margin-bottom:20px; font-size:13px; color:#7c2d12;">
              <div style="margin-bottom:6px;"><strong>Assigned Role(s):</strong> {roles_label}</div>
              <div><strong>Granted Surfaces:</strong> {layers_label}</div>
            </div>
            <p style="margin:0 0 22px; font-size:13.5px; line-height:1.6; color:#475569;">
              {html.escape(extra_note)}
            </p>
            <div style="text-align:center; margin:24px 0;">
              <a href="{safe_url}" style="display:inline-block; background:#ea580c; color:#ffffff; text-decoration:none; font-weight:700; font-size:14px; padding:12px 26px; border-radius:9px;">
                Accept Invitation &amp; Set Access
              </a>
            </div>
            <hr style="border:none; border-top:1px solid #e2e8f0; margin:24px 0 14px;">
            <p style="margin:0; font-size:12px; color:#64748b; word-break:break-all;">
              Direct link (single-use):<br>
              <a href="{safe_url}" style="color:#ea580c;">{safe_url}</a>
            </p>
          </div>
        </div>
      </body>
    </html>
    """.strip()


class EmailSender:
    """Delivers invitation & diagnostic emails using Org SMTP, global .env SMTP, or console fallback."""

    def __init__(self, smtp_factory: Callable[..., Any] | None = None) -> None:
        self._smtp_factory = smtp_factory

    def resolve_effective_smtp(
        self,
        org_smtp: dict[str, Any] | None,
        global_smtp: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        if org_smtp and org_smtp.get("enabled") and str(org_smtp.get("smtp_host", "")).strip():
            return "org_smtp", {
                "host": str(org_smtp["smtp_host"]).strip(),
                "port": int(org_smtp.get("smtp_port") or 587),
                "username": str(org_smtp.get("smtp_username") or "").strip(),
                "password": str(org_smtp.get("smtp_password") or ""),
                "from_email": str(org_smtp.get("from_email") or org_smtp.get("smtp_username") or "noreply@agentonex.local").strip(),
                "from_name": str(org_smtp.get("from_name") or "AgentoNex").strip(),
                "use_tls": bool(org_smtp.get("use_tls", True)),
            }

        if global_smtp and global_smtp.get("enabled") and str(global_smtp.get("smtp_host", "")).strip():
            return "global_smtp", {
                "host": str(global_smtp["smtp_host"]).strip(),
                "port": int(global_smtp.get("smtp_port") or 587),
                "username": str(global_smtp.get("smtp_username") or "").strip(),
                "password": str(global_smtp.get("smtp_password") or ""),
                "from_email": str(global_smtp.get("from_email") or global_smtp.get("smtp_username") or "noreply@agentonex.local").strip(),
                "from_name": str(global_smtp.get("from_name") or "AgentoNex").strip(),
                "use_tls": bool(global_smtp.get("use_tls", True)),
            }

        env_host = os.getenv("SMTP_HOST") or os.getenv("SMTP_SERVER") or ""
        if env_host.strip():
            return "global_smtp", {
                "host": env_host.strip(),
                "port": int(os.getenv("SMTP_PORT", "587")),
                "username": (os.getenv("SMTP_USER") or os.getenv("SMTP_USERNAME") or "").strip(),
                "password": os.getenv("SMTP_PASSWORD") or "",
                "from_email": (os.getenv("EMAIL_FROM") or os.getenv("SMTP_USER") or "noreply@agentonex.local").strip(),
                "from_name": os.getenv("EMAIL_FROM_NAME", "AgentoNex").strip(),
                "use_tls": os.getenv("SMTP_USE_TLS", "true").lower() != "false",
            }

        return "console", {}

    def _send_via_smtp(self, cfg: dict[str, Any], to_email: str, subject: str, html_body: str) -> None:
        msg = MIMEMultipart("alternative")
        from_header = f'{cfg["from_name"]} <{cfg["from_email"]}>' if cfg.get("from_name") else cfg["from_email"]
        msg["From"] = from_header
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(html_body, "html"))

        host = cfg["host"]
        port = int(cfg["port"])
        use_tls = bool(cfg.get("use_tls", True))
        if self._smtp_factory is not None:
            server = self._smtp_factory(host, port, timeout=8)
        elif port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=8)
        else:
            server = smtplib.SMTP(host, port, timeout=8)

        try:
            if use_tls and port != 465 and hasattr(server, "starttls"):
                server.starttls()
            if cfg.get("username"):
                server.login(cfg["username"], cfg.get("password", ""))
            server.send_message(msg)
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass

    def send_invitation_email(
        self,
        *,
        to_email: str,
        invite_url: str,
        org_name: str,
        roles: list[str],
        allowed_layers: list[str],
        password_mode: str,
        org_smtp: dict[str, Any] | None = None,
        global_smtp: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        mode, cfg = self.resolve_effective_smtp(org_smtp, global_smtp=global_smtp)
        if mode == "console":
            logger.info("Console invite fallback for %s (%s): %s", to_email, org_name, invite_url)
            return {
                "sent": False,
                "mode": "console",
                "detail": "SMTP not configured yet; copy and share the single-use invite link.",
            }

        subject = f"You're invited to join {org_name} on AgentoNex"
        html_body = build_invitation_email_html(
            invite_url=invite_url,
            org_name=org_name,
            roles=roles,
            allowed_layers=allowed_layers,
            password_mode=password_mode,
        )
        try:
            self._send_via_smtp(cfg, to_email, subject, html_body)
            return {"sent": True, "mode": mode, "detail": f"Invitation email sent via {mode}."}
        except Exception as exc:  # noqa: BLE001
            logger.warning("SMTP invite delivery failed for %s: %s", to_email, exc)
            return {
                "sent": False,
                "mode": mode,
                "detail": f"SMTP send failed ({exc}); share the copied invite link manually.",
            }

    def send_test_email(
        self,
        *,
        to_email: str,
        org_name: str,
        org_smtp: dict[str, Any] | None = None,
        global_smtp: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        mode, cfg = self.resolve_effective_smtp(org_smtp, global_smtp=global_smtp)
        if mode == "console":
            raise RuntimeError("SMTP is not configured. Save host, port, and sender details first.")
        html_body = (
            f"<p>AgentoNex SMTP configuration test succeeded for <strong>{html.escape(org_name)}</strong> "
            f"(mode: <code>{mode}</code>).</p>"
        )
        self._send_via_smtp(cfg, to_email, f"[AgentoNex] SMTP Test for {org_name}", html_body)
        return {"sent": True, "mode": mode, "to_email": to_email}
