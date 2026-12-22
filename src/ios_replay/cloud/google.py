"""Google authenticates a browser. Only Tapirun grants membership and issues sessions."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import secrets
import time
from pathlib import Path
from typing import Literal
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import Field, SecretStr

from .._native import backend
from ..common import ReplayError
from ..compute import Identifier
from ..config import endpoint
from ..models import Model
from .access import dispatch
from .delegation import owner
from .identity import auth, issue, principal, scoped
from .ingress import denied
from .protocol import PERMISSIONS, Token, digest, key, uid

ISSUER = "https://accounts.google.com"
CALLBACK = "/v1/google/callback"
FLOW = "__Host-stackbrd-flow"
PENDING = "__Host-stackbrd-pending"
SESSION = "__Host-stackbrd"
TTL = 8 * 3600
PUBLIC = {
    CALLBACK,
    "/v1/google/start",
    "/v1/google/session",
    "/v1/google/confirm",
    "/v1/google/logout",
}
EMAIL = r"^[^\s@]{1,64}@[^\s@.]+(?:\.[^\s@.]+)+$"


class Config(Model):
    origin: str = Field(pattern=r"^https://[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$")
    client_id: str = Field(pattern=r"^[a-zA-Z0-9_.-]+\.apps\.googleusercontent\.com$")
    client_secret: SecretStr = Field(min_length=1)
    agent_tunnel_port: int | None = Field(default=None, ge=1, le=65535, strict=True)


class Invite(Model):
    email: str = Field(pattern=EMAIL, max_length=254)
    role: Literal["developer", "viewer"] = "developer"
    expires_in: int = Field(default=86400, ge=60, le=604800)


class Start(Model):
    code: Token | None = Field(default=None, repr=False)


class Confirm(Model):
    organization: Identifier
    policy: str


def rejected():
    return ReplayError("google_denied", "Check the account and invitation, then start again.", 403)


def cookie(response, name, value="", age=0):
    response.set_cookie(
        name, value, max_age=age, secure=True, httponly=True, samesite="lax", path="/"
    )


class Google:
    def __init__(self, config: Config):
        self.origin = endpoint(config.origin)
        self.agent_origin = (
            f"http://127.0.0.1:{config.agent_tunnel_port}"
            if config.agent_tunnel_port
            else self.origin
        )
        self.client_id = config.client_id
        self.secret = config.client_secret
        self.jwks = jwt.PyJWKClient("https://www.googleapis.com/oauth2/v3/certs", timeout=5)

    def authorize(self, state, nonce, verifier):
        if backend is not None:
            return backend.google_authorize(self.origin, self.client_id, state, nonce, verifier)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        return (
            ISSUER
            + "/o/oauth2/v2/auth?"
            + urlencode(
                {
                    "client_id": self.client_id,
                    "redirect_uri": self.origin + CALLBACK,
                    "response_type": "code",
                    "scope": "openid email",
                    "prompt": "select_account",
                    "state": state,
                    "nonce": nonce,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
        )

    def verify(self, token, nonce_hash):
        signing = self.jwks.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing.key,
            algorithms=["RS256"],
            audience=self.client_id,
            issuer=[ISSUER, "accounts.google.com"],
            options={
                "require": ["exp", "iat", "iss", "aud", "nonce", "sub", "email", "email_verified"],
                "strict_aud": True,
            },
        )
        if (
            claims.get("azp", self.client_id) != self.client_id
            or claims["email_verified"] is not True
            or not isinstance(claims["nonce"], str)
            or not secrets.compare_digest(digest(claims["nonce"]), nonce_hash)
            or not 1 <= len(claims["sub"]) <= 255
            or len(claims["email"]) > 254
            or not re.fullmatch(EMAIL, claims["email"])
        ):
            raise rejected()
        return claims["sub"], claims["email"].casefold()

    async def exchange(self, code, verifier, nonce_hash):
        if backend is not None:
            subject, email = await asyncio.to_thread(
                backend.google_exchange,
                self.origin,
                self.client_id,
                self.secret.get_secret_value(),
                code,
                verifier,
                nonce_hash,
            )
            return subject, email.casefold()
        async with httpx.AsyncClient(trust_env=False, timeout=10, follow_redirects=False) as http:
            response = await http.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": self.client_id,
                    "client_secret": self.secret.get_secret_value(),
                    "grant_type": "authorization_code",
                    "redirect_uri": self.origin + CALLBACK,
                    "code_verifier": verifier,
                },
            )
            if response.status_code != 200:
                raise rejected()
            token = response.json()["id_token"]
        return await asyncio.to_thread(self.verify, token, nonce_hash)


def configured(folder: Path):
    from .cli import private_json

    path = folder / "google.json"
    if not path.exists():
        return None
    try:
        return Google(Config.model_validate(private_json(path)))
    except (ValueError, TypeError, ReplayError):
        raise ReplayError(
            "invalid_google", "Check the private google.json configuration."
        ) from None


def browser(request, provider):
    """Cookie requests require same-origin JavaScript. Only the OAuth redirect is a navigation."""
    path = request.scope["path"]
    if path == "/v1/google/invitations":
        return False
    if path.startswith("/v1/agent-connect/"):
        if (
            provider
            and request.state.channel == "client"
            and not any(k in request.headers for k in ("authorization", "cookie", "origin"))
            and (
                (
                    request.method == "GET"
                    and re.fullmatch(r"/v1/agent-connect/tapirun(?:\.sig|\.pub)?", path)
                )
                or (
                    request.method == "POST"
                    and re.fullmatch(r"/v1/agent-connect/(start|poll|accept|kit)", path)
                )
            )
        ):
            return True
        raise denied()
    if not path.startswith("/v1/google/") and (
        "authorization" in request.headers
        or SESSION not in request.cookies
        or not path.startswith("/v1/")
    ):
        return False
    if not provider or request.state.channel != "client" or "authorization" in request.headers:
        raise denied()
    if path != CALLBACK:
        if request.headers.getlist("x-stackbrd-console") != ["1"]:
            raise denied()
        if request.method != "GET" and request.headers.getlist("origin") != [provider.origin]:
            raise denied()
        if request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
            raise denied()
    request.state.fingerprint = digest(request.cookies.get(SESSION, ""))
    request.state.browser = True
    return path in PUBLIC


# Explicit owner console operations on the client listener. The private control
# listener retains credentials, membership, enrollment, revocation and deployment.
INFRA_READ = re.compile(
    r"/v1/(?:organization|stats|metrics|hosts|history|activity|images|deployment|incidents|"
    r"usage/statement|(?:timeline|jobs)/[0-9a-f]{32})"
)
INFRA_POST = re.compile(r"/v1/(?:estimate|hosts/[0-9a-f]{32}/(?:drain|resume))")


def restrict(request, who):
    web = who.kind == "web"
    if web != getattr(request.state, "browser", False):
        raise denied()
    if not web and not scoped(request.app.state.db, who):
        return
    path = request.scope["path"]
    if backend is not None:
        if backend.allowed_route(request.method, path, web, who.web_owner):
            return
        raise denied()
    if who.web_owner and (
        (request.method == "GET" and INFRA_READ.fullmatch(path))
        or (request.method == "POST" and INFRA_POST.fullmatch(path))
        or (
            request.method in ("GET", "POST", "DELETE")
            and re.fullmatch(r"/v1/artifacts/[0-9a-f]{32}/replay", path)
        )
    ):
        return
    # Regular members and scoped agents cannot access infrastructure or account management.
    if (
        not web
        and re.fullmatch(
            r"/v1/projects/[0-9a-f]{32}/build-missions/(ios|android)"
            + ("/approval" if request.method == "GET" else ""),
            path,
        )
        and request.method in ("GET", "POST")
    ):
        return
    if request.method == "GET" and re.fullmatch(
        r"/v1/(?:whoami|capacity|projects|missions(?:/[a-f0-9]{32}(?:/source|/proposals/[2-5]|/live/[a-f0-9]{32})?)?|"
        r"artifacts(?:/[a-f0-9]{32}(?:/download)?)?|agent-links/[a-f0-9]{32})",
        path,
    ):
        return
    if web and re.fullmatch(r"/v1/google/agents(?:/[a-f0-9]{32}(?:/kit)?)?", path):
        return
    if web and (
        (request.method, path) in {("GET", "/v1/google/library"), ("POST", "/v1/google/launch")}
        or (
            request.method in ("GET", "POST")
            and re.fullmatch(r"/v1/google/agents/pair/[a-f0-9]{32}", path)
        )
    ):
        return
    if request.method == "POST" and (
        re.fullmatch(r"/v1/missions/[a-f0-9]{32}/cancel", path)
        or (not web and re.fullmatch(r"/v1/missions(?:/[a-f0-9]{32}/repair)?", path))
    ):
        return
    if (
        not web
        and request.method == "DELETE"
        and re.fullmatch(r"/v1/agent-links/[a-f0-9]{32}", path)
    ):
        return
    raise denied()


def options(db, pending):
    account = db.one(
        "SELECT user,email FROM google_accounts WHERE issuer=? AND subject=?",
        ISSUER,
        pending["subject"],
    )
    user = account["user"] if account else None
    invite = pending["invitation"]
    if invite:
        row = db.one(
            "SELECT * FROM codes WHERE purpose='google' AND hash=? AND expires>?",
            invite,
            time.time(),
        )
        if not row or row["name"] != pending["email"]:
            raise rejected()
        admin = principal(db, "id", row["creator"])
        owner(admin)
        if admin.org != row["org"] or db.one(
            "SELECT 1 FROM members WHERE org=? AND user=?", row["org"], user
        ):
            raise rejected()
        # A name match never proves possession of an existing account.
        if db.one(
            "SELECT 1 FROM google_accounts WHERE email=? AND user IS NOT ?", pending["email"], user
        ) or db.one(
            """SELECT 1 FROM members m JOIN users u ON u.id=m.user
               WHERE m.org=? AND lower(u.name)=? AND u.id IS NOT ?""",
            row["org"],
            pending["email"],
            user,
        ):
            raise rejected()
        memberships = [(row["org"], row["role"])]
    else:
        memberships = db.all(
            """SELECT org,role FROM members WHERE user=? AND
               (role IN ('developer','viewer') OR (role='owner' AND ?))""",
            user,
            bool(account and account["email"] == pending["email"]),
        )
    if not memberships:
        raise rejected()
    teams = []
    for org, role in memberships:
        team = dict(
            db.one(
                "SELECT id,name,capacity,queue,retention,providers FROM organizations WHERE id=?",
                org,
            )
        )
        team["role"] = role
        team["policy"] = digest(repr((team, pending["subject"], invite)))
        teams.append(team)
    return user, teams


def current(request):
    try:
        who = auth(request)
    except ReplayError:
        return None
    return who if who.kind == "web" else None


def end_session(request):
    if who := current(request):
        db = request.app.state.db
        db.run("UPDATE credentials SET revoked=? WHERE id=?", time.time(), who.id)
        db.run("DELETE FROM codes WHERE creator=?", who.id)
        db.event(who.org, who.user, "web.logout", who.id)


def pending_login(request):
    pending = request.app.state.db.one(
        "SELECT * FROM google_pending WHERE browser=? AND expires>?",
        digest(request.cookies.get(PENDING, "")),
        time.time(),
    )
    if not pending:
        raise rejected()
    return pending


def register(app: FastAPI, provider):
    @app.post("/v1/google/invitations", status_code=201)
    async def invite_google(request: Request, body: Invite) -> dict:
        if request.state.channel != "owner" or not provider:
            raise denied()
        if backend is not None:
            invitation = dispatch(
                request,
                "google_invite",
                role=body.role,
                email=body.email.casefold(),
                expires_in=body.expires_in,
            )
            return {**invitation, "console": provider.origin + "/index.html#cloud"}
        who = auth(request)
        owner(who)
        db = app.state.db
        code = key()
        expires = time.time() + body.expires_in
        with db.write():
            db.run(
                "INSERT INTO codes VALUES(?,?,'google',?,?,?,?)",
                digest(code),
                who.org,
                expires,
                body.role,
                body.email.casefold(),
                who.id,
            )
            db.event(who.org, who.id, "google.invited", digest(code)[:32], role=body.role)
        return {
            "code": code,
            "console": provider.origin + "/index.html#cloud",
            "expires_at": expires,
        }

    @app.post("/v1/google/start", include_in_schema=False)
    async def start(request: Request, response: Response, body: Start):
        if backend is not None:
            attempt = dispatch(
                request,
                "google_begin",
                body,
                flow=request.cookies.get(FLOW, ""),
                pending=request.cookies.get(PENDING, ""),
            )
            cookie(response, FLOW, attempt["verifier"], 300)
            cookie(response, PENDING)
            return {"url": provider.authorize(**attempt)}
        db = app.state.db
        state, nonce, verifier = key(), key(), key()
        now = time.time()
        with db.write():
            db.run(
                "DELETE FROM google_attempts WHERE expires<=? OR browser=?",
                now,
                digest(request.cookies.get(FLOW, "")),
            )
            db.run(
                "DELETE FROM google_pending WHERE expires<=? OR browser=?",
                now,
                digest(request.cookies.get(PENDING, "")),
            )
            db.run(
                "INSERT INTO google_attempts VALUES(?,?,?,?,?)",
                digest(state),
                digest(verifier),
                digest(nonce),
                digest(body.code) if body.code else None,
                now + 300,
            )
        cookie(response, FLOW, verifier, 300)
        cookie(response, PENDING)
        return {"url": provider.authorize(state, nonce, verifier)}

    @app.get(CALLBACK, include_in_schema=False)
    async def callback(request: Request):
        db = app.state.db
        params = request.query_params
        failed = RedirectResponse("/index.html#cloud/denied", status_code=303)
        verifier = request.cookies.get(FLOW, "")
        if not verifier or len(params.getlist("state")) != 1:
            return failed
        if backend is not None:
            attempt = dispatch(request, "google_callback", flow=verifier, state=params["state"])
        else:
            with db.write():
                attempt = db.one(
                    "DELETE FROM google_attempts WHERE state=? AND browser=? RETURNING *",
                    digest(params["state"]),
                    digest(verifier),
                )
        if (
            not attempt
            or attempt["expires"] <= time.time()
            or "error" in params
            or len(params.getlist("code")) != 1
        ):
            return failed
        try:
            subject, email = await provider.exchange(params["code"], verifier, attempt["nonce"])
            if backend is not None:
                ticket = dispatch(
                    request,
                    "google_pending",
                    subject=subject,
                    email=email,
                    invitation=attempt["invitation"],
                )["ticket"]
            else:
                ticket = key()
                with db.write():
                    row = {"subject": subject, "email": email, "invitation": attempt["invitation"]}
                    options(db, row)
                    db.run(
                        "INSERT INTO google_pending VALUES(?,?,?,?,?)",
                        digest(ticket),
                        subject,
                        email,
                        row["invitation"],
                        time.time() + 300,
                    )
        except (
            ReplayError,
            httpx.HTTPError,
            jwt.PyJWTError,
            ValueError,
            KeyError,
            TypeError,
            OverflowError,
        ):
            return failed
        result = RedirectResponse("/index.html#cloud/confirm", status_code=303)
        cookie(result, FLOW)
        cookie(result, PENDING, ticket, 300)
        return result

    @app.get("/v1/google/session", include_in_schema=False)
    async def session(request: Request):
        if backend is not None:
            return dispatch(request, "google_session", pending=request.cookies.get(PENDING))
        db = app.state.db
        if PENDING in request.cookies:
            try:
                pending = pending_login(request)
                _, teams = options(db, pending)
                return {
                    "email": pending["email"],
                    "teams": teams,
                    "joining": bool(pending["invitation"]),
                }
            except ReplayError:
                pass
        who = current(request)
        if not who:
            return {"active": False}
        return {
            "active": True,
            "team": db.one("SELECT name FROM organizations WHERE id=?", who.org)[0],
            "teams": [
                dict(r)
                for r in db.all(
                    """SELECT o.name,o.id FROM organizations o JOIN members m ON m.org=o.id
                    WHERE m.user=? AND m.role IN ('developer','viewer','owner')""",
                    who.user,
                )
            ],
        }

    @app.post("/v1/google/confirm", include_in_schema=False)
    async def confirm(request: Request, response: Response, body: Confirm):
        if backend is not None:
            result = dispatch(
                request, "google_confirm", body, pending=request.cookies.get(PENDING, "")
            )
            cookie(response, PENDING)
            cookie(response, SESSION, result["token"], TTL)
            return {"active": True}
        db = app.state.db
        with db.write():
            pending = pending_login(request)
            user, teams = options(db, pending)
            team = next(
                (t for t in teams if t["id"] == body.organization and t["policy"] == body.policy),
                None,
            )
            if not team:
                raise rejected()
            org, role = team["id"], team["role"]
            if pending["invitation"]:
                if not user:
                    user = uid()
                    db.run("INSERT INTO users VALUES(?,?,?)", user, pending["email"], time.time())
                    db.run(
                        "INSERT INTO google_accounts VALUES(?,?,?,?)",
                        ISSUER,
                        pending["subject"],
                        pending["email"],
                        user,
                    )
                db.run("INSERT INTO members VALUES(?,?,?)", org, user, role)
                db.run("DELETE FROM codes WHERE hash=?", pending["invitation"])
                db.event(org, user, "member.joined", user, role=role)
            db.run("DELETE FROM google_pending WHERE browser=?", pending["browser"])
            end_session(request)
            _, token = issue(
                db,
                org,
                user,
                pending["email"],
                "web",
                PERMISSIONS[role] & PERMISSIONS["developer"],
                time.time() + TTL,
            )
        cookie(response, PENDING)
        cookie(response, SESSION, token, TTL)
        return {"active": True}

    @app.post("/v1/google/logout", include_in_schema=False)
    async def logout(request: Request, response: Response):
        if backend is not None:
            dispatch(
                request,
                "google_logout",
                flow=request.cookies.get(FLOW, ""),
                pending=request.cookies.get(PENDING, ""),
            )
        else:
            db = app.state.db
            with db.write():
                end_session(request)
                db.run(
                    "DELETE FROM google_pending WHERE browser=?",
                    digest(request.cookies.get(PENDING, "")),
                )
                db.run(
                    "DELETE FROM google_attempts WHERE browser=?",
                    digest(request.cookies.get(FLOW, "")),
                )
        for name in (FLOW, PENDING, SESSION):
            cookie(response, name)
        return {"active": False}
