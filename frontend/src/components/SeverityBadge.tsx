import { formatLabel } from "../utils/format";

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`severity-badge severity-${severity.toLowerCase()}`}>
      <span className="severity-dot" aria-hidden="true" />
      {formatLabel(severity)}
    </span>
  );
}
