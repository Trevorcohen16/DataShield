import { createAccessControl } from "better-auth/plugins/access";
import {
  adminAc,
  defaultStatements,
} from "better-auth/plugins/admin/access";

/**
 * Better Auth owns the persisted user.role field after the Admin plugin is
 * enabled. These permissions describe operator capabilities; application
 * routes must still enforce authorization on the server.
 */
const statement = {
  ...defaultStatements,
  dashboard: ["read", "manage"],
  organizations: ["read", "create", "update", "suspend"],
  apiKeys: ["read", "create", "revoke"],
} as const;

export const operatorAccessControl = createAccessControl(statement);

export const ownerRole = operatorAccessControl.newRole({
  ...adminAc.statements,
  dashboard: ["read", "manage"],
  organizations: ["read", "create", "update", "suspend"],
  apiKeys: ["read", "create", "revoke"],
});

export const adminRole = operatorAccessControl.newRole({
  dashboard: ["read", "manage"],
  organizations: ["read"],
  apiKeys: ["read", "create", "revoke"],
});

export const viewerRole = operatorAccessControl.newRole({
  dashboard: ["read"],
  organizations: ["read"],
  apiKeys: ["read"],
});

export const operatorRoles = {
  owner: ownerRole,
  admin: adminRole,
  viewer: viewerRole,
} as const;
