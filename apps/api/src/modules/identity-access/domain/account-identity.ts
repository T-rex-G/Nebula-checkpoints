/*
 * The person behind an account, as the provider names them, and the connection
 * the account is: what the identity directory resolves to a principal and a
 * scope.
 */
export interface ProviderSubject {
  readonly provider: string;
  readonly authority: string;
  /* The provider's immutable id of the person, as text. */
  readonly subject: string;
  /* What the provider calls the person now. Shown, and compared with nothing. */
  readonly login: string;
  /* The account's own connection under that person. */
  readonly connection: string;
}

/* A principal's id, as the directory generates and reads it. */
export const PRINCIPAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
