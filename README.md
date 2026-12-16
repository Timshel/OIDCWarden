# OIDCWarden

Soft fork from [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden).
Goal is to provide an OIDC compatible solution with the ultimate goal of merging features back in Vaultwarden.

A master password is still required and not controlled by the SSO (depending on your point of view this might be a feature ;).

Bitwarden [key connector](https://bitwarden.com/help/about-key-connector) is not supported and due to the [license](https://github.com/bitwarden/key-connector/blob/main/LICENSE.txt) it's highly unlikely that it will ever be:

> 2.1 Commercial Module License. Subject to Your compliance with this Agreement, Bitwarden hereby grants to You a limited, non-exclusive, non-transferable, royalty-free license to use the Commercial Modules for the sole purposes of internal development and internal testing, and only in a non-production environment.

## Sponsors

Project made possible with support from the [sponsors](https://github.com/sponsors/Timshel).
\
Would not be possible without the maintainers and contributors of the source project [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden).

More sponsors are needed to ensure continued support, if possible please help :).

It would make possible working on new features such as backchannel logout and adding more integration tests.

## Versions

Tagged version are based on Bitwarden web client releases, Ex: `v2024.8.3-1` is the first release compatible with web client `v2024.8.3`.
\
See [changelog](CHANGELOG.md) for more details.

## Testing

New release are tested using Playwright integration tests. Currenttly tested flow include:

- Account
  - Creation flow using create page and SSO.
  - Login flow using Master password and/or SSO
  - 2FA using email and TOTP (with/without SSO)
  - 2FA recovery
  - Emergency access
  - Trusting a device using Master password or another device
  - Changing the Master password
  - Changing the Key settings (KDF iterations and Argon2 switch)
  - Role mapping (access to admin console)
- Vault
  - Create a password and ssh key entry
  - Create and consult a Send with and without password
- Organization
  - creation and collection creation
  - invitation using Master password and SSO
  - auto-invitation
  - membership role sync (Owner, admin ...)
  - membership revocation
  - admin account recovery

Goal will be to continue to increase the test coverage but I would recommend to always deploy a specific version and always backup/test before deploying a new release.

## Configuration

See details in [SSO.md](SSO.md).

## Differences with Vaultwarden

- When SSO is activated, organization invitation will redirect to SSO login (Vaultwarden require `SSO_ONLY=true` too).
- The default web client set the SSO login as the default action but still require email.
- `ENFORCE_SINGLE_ORG_WITH_RESET_PW_POLICY` is disabled by default
  :warning: This does mean that an admin could gain access to another organization by resetting a user password.
- During SSO enrollment (even without the invitation link), if an Organization invitation is found it will be picked-up (Password strengh requirement will apply and key will be enrolled).


## Additional Features

The goal is to backports features in Vaultwarden:

- Allow role mapping: https://github.com/dani-garcia/vaultwarden/pull/6158
- Send email verification support: https://github.com/dani-garcia/vaultwarden/pull/7363
- Support admin 2FA reset: https://github.com/dani-garcia/vaultwarden/pull/7435
- `SSO_SIGNUPS_ALLOWED`: https://github.com/dani-garcia/vaultwarden/pull/7272
- `ACR` and `AMR` to limit login or skip 2FA, inspired by: https://github.com/dani-garcia/vaultwarden/pull/7749

### No email on login

#### Web client

An alternative client exits to remove the need to input an email but it has some [limitations](https://github.com/Timshel/oidc_web_vault#override-client-limitations).

When running the docker image it can be actiate with `SSO_FRONTEND='override'`.

#### Extension

Custom extension build for Firefox and Chrome are available at [oidc_web_vault](https://github.com/Timshel/oidc_web_vault/releases/latest).

### Trusted device encryption

Allow to authenticate using SSO and decrypt the vault using a device-stored encryption key ([About trusted devices](https://bitwarden.com/help/about-trusted-devices/)).
\
As currently implemented setting a Master password is still required, the option to trust a device will not be available during onboarding.

This feature is controlled by the configuration key `SSO_TRUSTED_DEVICE_ENCRYPTION`.

### Sync on Refresh

Role and Organization mapping can be read from the id token or the user info endpoint.
Sync is done by default at login and optionally on token refresh (this can be expensive since the client can span the endpoint).

- `SSO_SYNC_ON_REFRESH`: Enable to refresh role, orgs and groups on refresh_token.

### Role mapping

Allow to map roles from the Access token to users to grant access to `VaultWarden` `admin` console ([documentation](https://github.com/dani-garcia/vaultwarden/wiki/Enabling-admin-page#using-the-vaultwarden-admin-panel)).
Support two roles: `admin` or `user`.

This feature is controlled by the following conf:

- `SSO_ROLES_ENABLED`: control if the mapping is done, default is `false`
- `SSO_ROLES_DEFAULT_TO_USER`: do not block login in case of missing or invalid roles, default is `true`.
- `SSO_ROLES_TOKEN_PATH=/resource_access/${SSO_CLIENT_ID}/roles`: path to read roles in the id token or user info (used by organization membership role too).

### Organization mapping

Allow to synchronize Organization and Groups.

#### Organization invitation

The organization need to be manually created first.
Will use the email associated with the Organization to send further notifications (admin side).

Invitation flow will look like this:

- Decode the JWT Access token and check if a list of organization is present (default path is `/groups`).
- Check if a matching Organization exists and if the user is not part of it.
- if mail are activated invite the user to the Organization
  - The user will need to click on the link in the mail he received
  - A notification is sent to the `email` associated with the Organization that a new user is ready to join
  - An admin will have to validate the user to finalize the user joining the org.
- Otherwise just add the user to the Organization
  - An admin will have to validate the user to confirm the user joining the org.

One of the bonus of invitation is that if an organization defines a specific password policy then it will apply to new user when they set their new master password.
If a user is part of two organizations then it will order them using the role of the user (`Owner`, `Admin`, `User` or `Manager` for now manager is last :() and return the password policy of the first one.

This feature is controlled with the following configuration:

- `SSO_SCOPES`: Optional scope override if additional scopes are needed, default is `"email profile"`
- `SSO_ORGANIZATIONS_ENABLED`: control if the mapping is done, default is `false`
- `SSO_ORGANIZATIONS_TOKEN_PATH`: path to read organization and groups in the id token or user info, default is `/groups`

#### Organization revocation

If a user is removed from the provider group, the membership will be revoked. User will lose access but no admin intervention will be needed to grant access back.
\
The state of the membership is kept (`invited`, `confirmed`, `accepted`) and will be restored if the user is once again added to the group/organization.
\
If a provider group cannot be matched to an organization or group then revocation will be disabled to prevent wiping organization in case of a config error.
If you cannot restrict the groups sent by the provider, you can set the allowlist to limit the groups which are considered.

This feature is controlled with the following configuration:

- `SSO_ORGANIZATIONS_REVOCATION`: control if user revocation are made (default `false`).
- `SSO_PROVIDER_GROUPS_ALLOWLIST`: optional, list of provider groups to consider when mapping.


#### Organization member role

Custom roles can be sent to set the organization member role. Only on role can be defined for all organization.
If not present the user will be assigned the `User` membership.

Possible values include:

- `OrgNoSync`: Disable all organization sync for this user.
- `OrgOwner`: map to the `Owner` role, adding/removing this role has some requirements (is 2FA activated ? is-it the last `Owner` of the org ?).
- `OrgAdmin`: map to the `Admin` role.
- `OrgManager`: map to the custom role with with the ability to manage all collections.
- `OrgUser`: default, `User` can be granted access to all on no collections.

If no role is provided it will default to `User` on invitation and no change will be made for existing member role.

This feature is controlled with the following conf:

- `SSO_ROLES_TOKEN_PATH=/resource_access/${SSO_CLIENT_ID}/roles`: path to read roles in the Access token (The feature is active even if `SSO_ROLES_ENABLED` is disabled).
- `SSO_ORGANIZATIONS_ALL_COLLECTIONS`: are `User` granted access to all collections, default is `true` (will apply only when the user membership role change).

#### Organization groups

The groups will need to be created first. Then if present in the token user can be added/removed.

This feature is controlled with the following conf:

- `ORG_GROUPS_ENABLED`: Need to be activated.

#### Organization and Group mapping

There is multiple ways to match a given provider group value to an organization or a group.
\
Organizations (only when modifying it) and groups allow to set an `ExternalId` to help with this association.

Depending on the format of the provider value different logic will be used:

- simple `toto`:
  - Will match an Organization with a matching `name` or `ExternalId`
  - Will match a Group with a matching `ExternalId`.
- path style: `/org/group` or `org/group` will match using only the names of the organization and group.

Only the `path` style allows to match a group using its name. A simple value can match multiple Organization/Group, this will generate an error and disable sync.
When matching a group then the user will be considered part of the parent Organization even if it's not listed in the provider groups.

## Docker

Change the docker files to package both front-end from [Timshel/oidc_web_vault](https://github.com/Timshel/oidc_web_vault/releases).
\
By default it will use the release which only make the `sso` button visible.

If you want to use the version with the additional features mentioned, default redirection to `/sso` and fix organization invitation.
You need to pass an env variable: `-e SSO_FRONTEND='override'` (cf [start.sh](docker/start.sh)).

Docker images available at:

 - Docker hub [hub.docker.com/r/timshel/oidcwarden](https://hub.docker.com/r/timshel/oidcwarden/tags)
 - Github container registry [ghcr.io/timshel/oidcwarden](https://github.com/Timshel/oidcwarden/pkgs/container/oidcwarden)

## NixOS

A nixpkgs is available maintained by [@DerGrumpf](https://github.com/DerGrumpf)

OIDCWarden can be used with the existing [vaultwarden service](https://github.com/NixOS/nixpkgs/blob/master/nixos/modules/services/security/vaultwarden/default.nix) defined in [nixpkgs](https://github.com/NixOS/nixpkgs).

Just set the package option to: 
```nix 
services.vaultwarden.package = pkgs.oidcwarden;
```

### Front-end version

By default front-end version is fixed to prevent regression (check [CHANGELOG.md](CHANGELOG.md)).
\
When building the docker image it can be overridden by passing the `OIDC_WEB_RELEASE` arg.
\
Ex to build with latest: `--build-arg OIDC_WEB_RELEASE="https://github.com/Timshel/oidc_web_vault/releases/latest/download"`

## To test VaultWarden with Keycloak

[Readme](docker/keycloak/README.md)

## Migration from Vaultwarden

Only database difference is adding a column (`external_id`) on the `organizations` table the database.
But due to the history of the project the `__diesel_schema_migrations` table will contain additional migrations (which can safely run on a Vaultwarden DB).

### Revert database for Vaultwarden

Vaultwarden can run directly on the OIIDCWarden database.
\
But when reverting longterm to Vaultwarden I would recommend to cleanup the DB.
\
It can easily be done manually (Make a backup :) :

```psql
>BEGIN;
>DELETE FROM __diesel_schema_migrations WHERE version in ('20250514120000', '20251104120000', '20260128120000', '20260518120000'); -- sqlite won't have the `20251104120000` migration
>DROP INDEX IF EXISTS organizations_external_id; -- only sqlite
>ALTER TABLE organizations DROP COLUMN external_id;
> COMMIT / ROLLBACK;
```

## Configuration

### Zitadel

To use the role mapping feature you will need to define a custom mapping to return a simple list of role.
More details in Zitadel [documentation](https://zitadel.com/docs/guides/integrate/retrieve-user-roles#customize-roles-using-actions); the customization will look something like this:

```javascript
function flatRoles(ctx, api) {
  if (ctx.v1.user.grants == undefined || ctx.v1.user.grants.count == 0) {
    return;
  }

  let grants = [];
  ctx.v1.user.grants.grants.forEach(claim => {
    claim.roles.forEach(role => {
        grants.push(role)
    })
  })

  api.v1.claims.setClaim('my:zitadel:grants', grants)
}
```

## Experimental

### Cockroachdb db support

Initial work done by @haras-unicorn for `Vaultwarden`. Integrated here to see if there is any interest in the feature.

Support is present by default in the docker image (When compiling ensure to activcate the `cockroachdb` feature).
\
You can then configure the database url with:

```env
DATABASE_URL=cockroachdb://user:password@host[:port]/database_name
```
