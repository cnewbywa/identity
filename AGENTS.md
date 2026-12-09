# identity

Plans: https://github.com/cnewbywa/platform-plans (read-only mirror).

## Working agreements

- Commits and pull request titles follow Conventional Commits; every change goes through a pull request.
- `task --list` shows the available commands; `task setup` prepares a machine.

## Non-negotiables

- No secrets in the repository; no app-specific code: every app shares this platform.
- Custom code the platform needs is a Keycloak extension (plain Java) or a small Go service, never Micronaut or Spring.

## Skills

- Skill stack: core, review (from `ai-skills`).
