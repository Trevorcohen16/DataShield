export type OperatorRole = "owner" | "admin" | "viewer";

export type OwnerChangeDecision =
  | { allowed: true }
  | {
      allowed: false;
      reason: "last_owner_must_remain";
    };

/**
 * Protects the operator control plane from losing its final owner.
 *
 * Call this inside the same database transaction/lock that applies a role
 * change or operator deletion. The count must reflect active owner accounts
 * in the same operator realm.
 */
export function canChangeOperatorRole(input: {
  currentRole: OperatorRole;
  nextRole: OperatorRole | null;
  activeOwnerCount: number;
}): OwnerChangeDecision {
  const { currentRole, nextRole, activeOwnerCount } = input;

  if (!Number.isInteger(activeOwnerCount) || activeOwnerCount < 0) {
    throw new Error("activeOwnerCount must be a non-negative integer.");
  }

  const removesOwner = currentRole === "owner" && nextRole !== "owner";
  if (removesOwner && activeOwnerCount <= 1) {
    return {
      allowed: false,
      reason: "last_owner_must_remain",
    };
  }

  return { allowed: true };
}
