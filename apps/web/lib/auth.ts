import { betterAuth } from "better-auth";
import { nextCookies } from "better-auth/next-js";
import { admin as adminPlugin } from "better-auth/plugins";
import { Pool } from "pg";
import {
  operatorAccessControl,
  operatorRoles,
} from "@/lib/auth-permissions";

const databaseUrl = process.env.DATABASE_URL;
const authSecret = process.env.BETTER_AUTH_SECRET;
const baseURL =
  process.env.BETTER_AUTH_URL ??
  (process.env.NODE_ENV === "production" ? undefined : "http://localhost:3000");

if (!databaseUrl) {
  throw new Error("DATABASE_URL must be configured before using dashboard authentication.");
}
if (!baseURL) {
  throw new Error("BETTER_AUTH_URL must be set to the exact production dashboard origin.");
}
if (!authSecret || authSecret.length < 32) {
  throw new Error("BETTER_AUTH_SECRET must be configured with at least 32 characters.");
}

const pool = new Pool({
  connectionString: databaseUrl,
  max: 5,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

export const auth = betterAuth({
  appName: "DataShield",
  baseURL,
  secret: authSecret,
  database: pool,
  trustedOrigins: [baseURL],
  emailAndPassword: {
    enabled: true,
    disableSignUp: true,
  },
  plugins: [
    adminPlugin({
      ac: operatorAccessControl,
      roles: operatorRoles,
      defaultRole: "viewer",
      adminRoles: ["owner"],
    }),
    nextCookies(),
  ],
  session: {
    expiresIn: 60 * 60 * 12,
    updateAge: 60 * 60,
    // Always read the current database-backed session so role changes and
    // session revocation are not hidden by a cached cookie snapshot.
    cookieCache: {
      enabled: false,
    },
  },
});

export type DashboardSession = typeof auth.$Infer.Session;
