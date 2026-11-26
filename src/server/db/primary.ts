/**
 * Returns a D1 primary-pinned session (`withSession("first-primary")`) so auth, session revocation,
 * key versions, and setup state never read stale D1 read replicas.
 */
export function primaryDb(db: D1Database): D1DatabaseSession | D1Database {
  const withSession = (
    db as D1Database & {
      withSession?: (constraintOrBookmark?: string) => D1DatabaseSession;
    }
  ).withSession;
  if (typeof withSession === "function") {
    return withSession.call(db, "first-primary");
  }
  return db;
}
