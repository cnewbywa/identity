#!/usr/bin/env python3 -I
"""Checks the imported Keycloak realm by signing in: client secret, admin and user flows, TOTP.

usage: check-keycloak.py [keycloak-url]   (default https://auth.localtest.me:8443)
Needs Keycloak running with the realm imported ("task up"). Creates and removes its own users.
"""
import base64, hashlib, hmac, html, json, os, re, socket, struct, sys, time, urllib.error, urllib.parse, urllib.request

base = (sys.argv[1] if len(sys.argv) > 1 else "https://auth.localtest.me:8443").rstrip("/")
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The stack is on this machine: do not depend on public DNS (some routers refuse 127.0.0.1 answers).
_lookup = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _lookup("127.0.0.1" if host == "auth.localtest.me" else host, *a, **k)
os.environ["SSL_CERT_FILE"] = f"{root}/.certs/ca.crt"  # the local certificate authority
env = dict(l.rstrip("\n").split("=", 1) for l in open(f"{root}/.env") if "=" in l)
redirect = "https://app.localtest.me/callback"
password = "correct horse battery 1"  # check users only; removed at the end
failures = []
verifier = "check-verifier-" + "x" * 40  # PKCE for the check's own sign-ins
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
last_code = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def call(method, url, token=None, body=None, form=None):
    data = json.dumps(body).encode() if body is not None else urllib.parse.urlencode(form, doseq=True).encode() if form else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            text = r.read().decode()
            return r.status, (json.loads(text) if text.startswith(("{", "[")) else text), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


def totp(secret):
    counter = struct.pack(">Q", int(time.time()) // 30)
    mac = hmac.new(secret.encode(), counter, hashlib.sha1).digest()
    off = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def login(username, otp_secret=None):
    """Returns 'code' (signed in), 'totp-setup', 'totp-prompt' or the page title."""
    # Cookies are kept by hand: only Keycloak's are needed, for one sign-in.
    cookies = {}
    opener = urllib.request.build_opener(NoRedirect)
    q = urllib.parse.urlencode({"client_id": "platform-bff", "redirect_uri": redirect, "response_type": "code", "scope": "openid",
                                "code_challenge": challenge, "code_challenge_method": "S256"})

    def send(url, form=None):
        req = urllib.request.Request(url, data=urllib.parse.urlencode(form, doseq=True).encode() if form else None)
        req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        try:
            r = opener.open(req, timeout=20)
            status, body, headers = r.status, r.read().decode(), r.headers
        except urllib.error.HTTPError as e:
            status, body, headers = e.code, e.read().decode(), e.headers
        for line in headers.get_all("Set-Cookie") or []:
            name, _, rest = line.partition("=")
            cookies[name] = rest.split(";", 1)[0]
        return status, body, headers

    _, page, _ = send(f"{base}/realms/platform/protocol/openid-connect/auth?{q}")
    action = html.unescape(re.search(r'action="([^"]+)"', page).group(1))
    status, page, headers = send(action, {"username": username, "password": password, "credentialId": ""})
    for _ in range(3):
        if status in (301, 302, 303):
            location = headers["Location"] or ""
            if location.startswith(redirect + "?") and "code=" in location:
                last_code[:] = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["code"]
                return "code"
            return "totp-setup" if "execution=CONFIGURE_TOTP" in location else location
        if "totpSecret" in page or 'name="totp"' in page and "mode=manual" in page:
            return "totp-setup"
        if otp_secret and 'name="otp"' in page:
            action = html.unescape(re.search(r'action="([^"]+)"', page).group(1))
            status, page, headers = send(action, {"otp": totp(otp_secret), "login": "Sign In"})
            continue
        if 'name="otp"' in page:
            return "totp-prompt"
        break
    return re.search(r"<title>([^<]*)", page).group(1) if "<title>" in page else f"http {status}"


def claims(jwt):
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def token_exchange(username, full_checks=False):
    """What the BFF does: redeem the code, then swap the token for one meant for one service of the app.
    Returns the claims of the exchanged token."""
    url = f"{base}/realms/platform/protocol/openid-connect/token"
    client = {"client_id": "platform-bff", "client_secret": env["BFF_CLIENT_SECRET"]}
    status, tokens, _ = call("POST", url, form={**client, "grant_type": "authorization_code", "code": last_code[0],
                                                "redirect_uri": redirect, "code_verifier": verifier})
    if status != 200:
        return check("the bff redeems the code", False, f"{status} {tokens}")
    kind = "urn:ietf:params:oauth:token-type:access_token"
    swap = {**client, "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": tokens["access_token"], "subject_token_type": kind, "requested_token_type": kind}
    # The service and the app: the app's roles (resource_access.platform) come with the second audience.
    status, exchanged, _ = call("POST", url, form={**swap, "audience": ["account-service", "platform"]})
    if status != 200:
        return check(f"the bff exchanges a token for account-service and the app ({username})", False, f"{status} {exchanged}")
    got = claims(exchanged["access_token"])
    if full_checks:
        # The sign-in token already names account-service, so the audience alone would not show that
        # anything happened: a new token must have been issued, and other audiences must be refused.
        check("the exchange issues a new token", got.get("jti") != claims(tokens["access_token"]).get("jti"), got.get("jti"))
        refused, answer, _ = call("POST", url, form={**swap, "audience": "broker"})
        check("an audience the person has no access to is refused", refused == 400, f"{refused} {str(answer)[:120]}")
        # Asking for the app alone must give a token for it and not for account-service, which shows
        # the audience parameter is honoured.
        status, other, _ = call("POST", url, form={**swap, "audience": "platform"})
        other_aud = claims(other["access_token"]).get("aud") if status == 200 else status
        check("the exchange narrows the token to the audience asked for", other_aud == "platform", other_aud)
        aud = got.get("aud")
        check("the exchanged token is for the service and the app only",
              sorted(aud if isinstance(aud, list) else [aud]) == ["account-service", "platform"], aud)
        check("the exchanged token keeps the person and their username",
              got.get("sub") == claims(tokens["access_token"]).get("sub") and got.get("preferred_username") == username,
              str({k: got.get(k) for k in ("sub", "preferred_username")}))
    return got


def app_roles(token_claims):
    return (token_claims.get("resource_access") or {}).get("platform", {}).get("roles", [])


_, tok, _ = call("POST", f"{base}/realms/master/protocol/openid-connect/token",
                 form={"client_id": "admin-cli", "username": "admin", "password": env["KEYCLOAK_ADMIN_PASSWORD"], "grant_type": "password"})
token = tok["access_token"]
admin = f"{base}/admin/realms/platform"

_, clients, _ = call("GET", f"{admin}/clients?clientId=platform-bff", token)
_, secret, _ = call("GET", f"{admin}/clients/{clients[0]['id']}/client-secret", token)
check("platform-bff client secret comes from BFF_CLIENT_SECRET", secret["value"] == env["BFF_CLIENT_SECRET"])
_, scopes, _ = call("GET", f"{admin}/clients/{clients[0]['id']}/default-client-scopes", token)
check("platform-bff has the standard scopes", {"profile", "email", "roles"} <= {s["name"] for s in scopes})
mappers = {m["name"] for m in clients[0].get("protocolMappers", [])}
check("platform-bff access tokens get the account-service and the app's audience",
      {"account-service-audience", "platform-audience"} <= mappers)

otp_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"[:20]
users = {
    "check-admin": {"admin": True, "otp": False},
    "check-user": {"admin": False, "otp": False},
    "check-mfa": {"admin": False, "otp": True},
    "check-admin-mfa": {"admin": True, "otp": True},
    "check-other": {"admin": False, "otp": True},  # an admin of another app only
}
ids = {}
other_client = None


def must(what, answer):
    """A step of the setup that has to work, or the checks after it would test nothing."""
    if not 200 <= answer[0] < 300:
        sys.exit(f"setup failed: {what}: {answer[0]} {str(answer[1])[:200]}")
    return answer


# Leftovers of a killed run would make the creations below fail.
for name in users:
    _, found, _ = call("GET", f"{admin}/users?username={name}&exact=true", token)
    for u in found if isinstance(found, list) else []:
        call("DELETE", f"{admin}/users/{u['id']}", token)
_, stale, _ = call("GET", f"{admin}/clients?clientId=check-other-app", token)
for c in stale if isinstance(stale, list) else []:
    call("DELETE", f"{admin}/clients/{c['id']}", token)
try:
    _, platform_client, _ = call("GET", f"{admin}/clients?clientId=platform", token)
    _, role, _ = call("GET", f"{admin}/clients/{platform_client[0]['id']}/roles/app-admin", token)
    for name, opts in users.items():
        body = {"username": name, "email": f"{name}@example.test", "enabled": True, "emailVerified": True,
                "credentials": [{"type": "password", "value": password, "temporary": False}]}
        if opts["otp"]:
            body["credentials"].append({"type": "otp", "secretData": json.dumps({"value": otp_secret}),
                                        "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})})
        _, _, headers = must(f"create {name}", call("POST", f"{admin}/users", token, body))
        ids[name] = headers["Location"].rsplit("/", 1)[1]
        if opts["admin"]:
            must(f"make {name} an app-admin",
                 call("POST", f"{admin}/users/{ids[name]}/role-mappings/clients/{platform_client[0]['id']}", token, [role]))
    # A password-only app-admin must not be able to get a token without the second factor.
    token_url = f"{base}/realms/platform/protocol/openid-connect/token"
    for client in ({"client_id": "admin-cli"}, {"client_id": "platform-bff", "client_secret": env["BFF_CLIENT_SECRET"]}):
        status, answer, _ = call("POST", token_url, form={**client, "grant_type": "password", "username": "check-admin", "password": password})
        check(f"{client['client_id']} cannot sign in with a password alone", status == 400 and "unauthorized_client" in str(answer), f"{status} {str(answer)[:120]}")
    # Resetting a password by email must lead to the same second factor as signing in does.
    _, realm, _ = call("GET", admin, token)
    check("the realm uses the reset flow with the second factor", realm.get("resetCredentialsFlow") == "reset-credentials-mfa", realm.get("resetCredentialsFlow"))
    for flow, condition, negate in (("reset-credentials-mfa admin factor", "admin-role", "false"), ("reset-credentials-mfa user factor", "not-admin-role", "true")):
        _, steps, _ = call("GET", f"{admin}/authentication/flows/{urllib.parse.quote(flow)}/executions", token)
        names = [x.get("providerId") for x in steps] if isinstance(steps, list) else []
        required = [x for x in steps if x.get("providerId") == "auth-otp-form" and x.get("requirement") == "REQUIRED"] if names else []
        check(f"the reset asks {condition} users for the code", names[:1] == ["conditional-user-role"] and "auth-otp-form" in names and required, str(names))
        config_id = next((x.get("authenticationConfig") for x in steps if x.get("providerId") == "conditional-user-role"), None)
        _, config, _ = call("GET", f"{admin}/authentication/config/{config_id}", token) if config_id else (0, {}, None)
        settings = config.get("config", {}) if isinstance(config, dict) else {}
        check(f"the reset's {condition} condition is the second-factor role, {'not ' if negate == 'true' else ''}negated",
              settings.get("condUserRole") == "mfa-required" and settings.get("negate") == negate, str(settings))
    _, top, _ = call("GET", f"{admin}/authentication/flows/reset-credentials-mfa/executions", token)
    check("the reset flow runs both factor steps after the new password",
          [x.get("displayName") for x in top if x.get("level") == 0][-2:] == ["reset-credentials-mfa admin factor", "reset-credentials-mfa user factor"],
          str([x.get("displayName") for x in top if x.get("level") == 0]))
    # Another app's admin: a client of its own with an app-admin role, which must mean nothing here
    # except that it needs a second factor too (it is a composite of mfa-required, as every app's is).
    _, _, headers = must("create the other app's client", call("POST", f"{admin}/clients", token, {"clientId": "check-other-app", "bearerOnly": True}))
    other_client = headers["Location"].rsplit("/", 1)[1]
    must("create its app-admin role", call("POST", f"{admin}/clients/{other_client}/roles", token, {"name": "app-admin"}))
    _, other_role, _ = must("read its app-admin role", call("GET", f"{admin}/clients/{other_client}/roles/app-admin", token))
    _, mfa_role, _ = must("read mfa-required", call("GET", f"{admin}/roles/mfa-required", token))
    must("make its app-admin a composite of mfa-required", call("POST", f"{admin}/roles-by-id/{other_role['id']}/composites", token, [mfa_role]))
    must("make check-other its admin", call("POST", f"{admin}/users/{ids['check-other']}/role-mappings/clients/{other_client}", token, [other_role]))
    result = login("check-user")
    check("a user without MFA signs straight in", result == "code", result)
    if result == "code":
        got = token_exchange("check-user", full_checks=True)
        check("an ordinary user's token has no app-admin role", got is not None and "app-admin" not in app_roles(got), str(got and got.get("resource_access")))
    result = login("check-other")
    check("an admin of another app is asked for the code too", result == "totp-prompt", result)
    result = login("check-other", otp_secret)
    check("an admin of another app signs in with the code", result == "code", result)
    if result == "code":
        got = token_exchange("check-other")
        check("an admin of another app has no app-admin role here", got is not None and "app-admin" not in app_roles(got), str(got and got.get("resource_access")))
        check("the exchanged token carries nothing of the other app", got is not None and "check-other-app" not in (got.get("resource_access") or {}), str(got and got.get("resource_access")))
    result = login("check-admin-mfa", otp_secret)
    check("an app-admin with TOTP signs in with the code", result == "code", result)
    if result == "code":
        got = token_exchange("check-admin-mfa")
        check("an app-admin's token carries the app-admin role", got is not None and "app-admin" in app_roles(got), str(got and got.get("resource_access")))
    result = login("check-admin")
    check("an app-admin without MFA must set up TOTP", result == "totp-setup", result)
    check("a user with TOTP is asked for the code", login("check-mfa") == "totp-prompt")
    result = login("check-mfa", otp_secret)
    check("a user with TOTP signs in with the code", result == "code", result)
finally:
    if other_client:
        call("DELETE", f"{admin}/clients/{other_client}", token)
    for uid in ids.values():
        call("DELETE", f"{admin}/users/{uid}", token)

sys.exit(1 if failures else 0)
