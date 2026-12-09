# identity

Part of a technology test project.

The identity platform every app shares: one Keycloak (login, MFA, one realm for all apps) with its own
PostgreSQL, and Mailpit for the platform's email. OpenFGA, the authorization server, joins it in phase 2.

See the [project overview](https://github.com/cnewbywa/.github) and the [plans](https://github.com/cnewbywa/platform-plans/blob/main/docs/plans/README.md).

No custom authentication service is written: each app uses its framework's own security support, and
anything this platform needs beyond Keycloak is a Keycloak extension (plain Java) or a small Go service.

## Run it

The scripts are meant to work on Linux, macOS and Windows (Git Bash) alike. Only Linux (with WSL2) is
used and tested in CI; on the others it is best effort.

Needs Docker and a clone of [`.github`](https://github.com/cnewbywa/.github) next to this one. An app's
`task up` (see [`deploy`](https://github.com/cnewbywa/deploy)) starts this first; on its own:

```bash
task up
```

```bash
task down
```

| Address | What |
| --- | --- |
| https://auth.localtest.me:8443 | Keycloak (port 8443, because the apps' entrances use 443) |
| http://127.0.0.1:8025 | Mailpit |

`*.localtest.me` resolves to your own machine; a router that blocks that (DNS rebinding protection)
breaks sign-in.

## The realm

One realm, `platform`, for all apps. Each app is its own client in it, with its own redirect URIs and
token-exchange settings. `realm-platform.json` is imported when Keycloak first starts on an empty
database; to apply a change to it locally, `task down`, delete `.data` and `task up`.

`task check` signs in as test users (and removes them again) to check the realm: client secret, the
admin and user flows, TOTP and the token exchange.

## Local HTTPS

Creating the certificates needs OpenSSL 3.2 or newer (macOS ships LibreSSL: install OpenSSL there).

`task up` creates a certificate authority and one server certificate for every name below
`localtest.me` in `.certs`. The apps use the same certificate. The authority's key is not kept, and it
can only vouch for `localtest.me` names.

Your browser shows a warning until it trusts `ca.crt`. On Windows, in PowerShell, from this folder in WSL:

```powershell
certutil -user -addstore Root .certs\ca.crt
```

On Linux, import `ca.crt` as an authority in the browser's certificate settings.
New certificates (after 825 days, or when the folder is removed) need to be trusted again.

A Java service run from source needs the same trust:

```bash
export JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=$PWD/.certs/truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit"
```

## Licence

[Apache License 2.0](LICENSE)
