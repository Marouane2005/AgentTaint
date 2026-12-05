/** Read-only notice for the public demo, where Pro pages show seeded data. */
export function DemoNote({ children }: { children?: string }) {
  return (
    <div className="banner warn" role="note">
      <strong>Public demo: read-only preview.</strong>{" "}
      {children ??
        "These pages show the seeded demo session. Nothing can be changed here, and no license key is read from this server."}
    </div>
  );
}
