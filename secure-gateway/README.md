# Private OAuth gateway

This directory hosts the V2 Bukku MCP process behind a fail-closed OAuth 2.1 resource gateway. The internal proxy binds to loopback only; every public GET/POST/DELETE to `/mcp` requires a valid RS256 RFC 9068 access token for the exact configured Auth0 issuer, audience, dedicated OAuth client, owner user ID and `bukku:access` scope. Public endpoints are limited to discovery metadata and a non-sensitive readiness health check.

Install using `npm ci --prefix secure-gateway --ignore-scripts`. Run automated tests with `npm --prefix secure-gateway test`. Start with `npm --prefix secure-gateway start`. Set the following as hosting environment configuration, never in source control:

- `MCP_RESOURCE_URL`: canonical HTTPS MCP endpoint, exact Auth0 API identifier.
- `AUTH0_ISSUER`: Auth0 issuer HTTPS URL including trailing slash.
- `AUTH0_CLIENT_ID`: dedicated confidential OAuth client identifier.
- `AUTH0_OWNER_SUB`: exact owner Auth0 database user subject, not an email.
- `BUKKU_API_TOKEN`: Bukku API credential; use the hosting secret manager only.
- `BUKKU_COMPANY_SUBDOMAIN`: authorized company subdomain.

Set API application access per-client, no machine-to-machine grant, RBAC and the single owner scope, closed signup, RS256, OAuth authorization code + PKCE, exact ChatGPT callback, and refresh access if supported. Before attaching real credentials, verify the unauthenticated endpoint rejects requests, other users/clients are denied, and OAuth succeeds with the owner. Test only read operations against the live accounting account. Never fall back to an unauthenticated URL or print access tokens.
