/** Unified diff with added and removed lines marked by colour and by the +/- sign. */
export function DiffView({ diff, label }: { diff: string; label: string }) {
  const lines = diff.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  if (!lines.length) {
    return <p className="meta">No changes against the previous version.</p>;
  }
  return (
    <pre className="diff-view" aria-label={label} tabIndex={0}>
      {lines.map((line, i) => {
        const kind =
          line.startsWith("+++") || line.startsWith("---")
            ? "file"
            : line.startsWith("@@")
              ? "hunk"
              : line.startsWith("+")
                ? "add"
                : line.startsWith("-")
                  ? "del"
                  : "ctx";
        return (
          <span key={i} className={`diff-line diff-${kind}`}>
            {line || " "}
          </span>
        );
      })}
    </pre>
  );
}
