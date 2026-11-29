export function normalizeBearerAuthorization(
  header: string | null | undefined,
): string | null {
  const raw = header?.trim();
  if (!raw) return null;
  const match = /^Bearer\s+(.+)$/i.exec(raw);
  return match?.[1]?.trim() || null;
}

export function isCronAuthorized(
  header: string | null | undefined,
  secret: string,
): boolean {
  const candidate = normalizeBearerAuthorization(header);
  if (!candidate || candidate.length !== secret.length) return false;
  let difference = 0;
  for (let index = 0; index < candidate.length; index++) {
    difference |= candidate.charCodeAt(index) ^ secret.charCodeAt(index);
  }
  return difference === 0;
}
