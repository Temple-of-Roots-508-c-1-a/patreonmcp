# Private ChatGPT MCP OAuth integration

The default fixed bearer-token configuration is unchanged. The optional OAuth mode uses the MCP SDK's resource-server discovery and an external RFC 7662 authorization server. It is intentionally single-owner because every tool operates on the deployment's existing Patreon credentials.

## Prerequisites

Configure a trusted OAuth provider that supports authorization code + S256 PKCE, ChatGPT client registration (CIMD, DCR or a predefined client), resource/audience binding, and authenticated token introspection. The provider must emit issuer, subject, audience, expiration, client ID and scope in active introspection responses. Restrict consent to the owner and use the exact redirect URI shown by ChatGPT. Do not use Patreon creator credentials as the MCP OAuth client credentials.

Set these variables in Railway (secrets must never be committed):

- PATREON_MCP_OAUTH_ENABLED=1 (set only after the remaining configuration is ready)
- PATREON_MCP_OAUTH_ISSUER: exact provider issuer HTTPS URL
- PATREON_MCP_OAUTH_RESOURCE: canonical HTTPS MCP endpoint including /mcp
- PATREON_MCP_OAUTH_INTROSPECTION_URL: provider HTTPS introspection endpoint
- PATREON_MCP_OAUTH_CLIENT_ID and PATREON_MCP_OAUTH_CLIENT_SECRET: confidential resource-server introspection credentials
- PATREON_MCP_OAUTH_OWNER_SUB: exact trusted provider subject of the account owner

Configure the provider to grant patreon:manage and issue access tokens for the MCP resource. Existing PATREON_HTTP_BEARER_TOKEN remains configured for the default mode and remote-bind guard; OAuth mode uses SDK token authentication instead of the fixed-token middleware. Disable OAuth mode to roll back.

## Acceptance tests before production

Run repository CI. Deploy to an isolated test service without production Patreon credentials first. Verify anonymous tool calls, invalid tokens, wrong audience, other users, expired tokens and missing scopes are rejected. Verify protected-resource metadata points at the correct issuer and the provider publishes authorization metadata. Connect ChatGPT using OAuth, approve as the owner, and test a read-only tool. Test revocation and connection expiry. Do not deploy if any test fails.

This feature does not supply an authorization server, Patreon browser-session credentials, image uploads or shop management. The existing OAuth client registered with Patreon is for upstream Patreon access and does not by itself satisfy MCP OAuth. Production remains disabled until a provider is configured and verified.
