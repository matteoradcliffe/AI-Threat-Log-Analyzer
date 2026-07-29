export function formatDate(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit"
  }).format(parsed);
}

export function formatLabel(value: string): string {
  return value
    .split("_")
    .map((part) =>
      part.toLowerCase() === "ssh"
        ? "SSH"
        : part.charAt(0).toUpperCase() + part.slice(1)
    )
    .join(" ");
}

export function normalizeDateTimeInput(value: string): string | undefined {
  if (!value) return undefined;
  return value.length === 16 ? `${value}:00` : value;
}
