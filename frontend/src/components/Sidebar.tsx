import type { CurrentUser, PageName } from "../types";

interface SidebarProps {
  activePage: PageName;
  user: CurrentUser;
  onNavigate: (page: PageName) => void;
}

const investigationItems: Array<{
  id: PageName;
  label: string;
  marker: string;
}> = [
  { id: "dashboard", label: "Dashboard", marker: "D" },
  { id: "alerts", label: "Alerts", marker: "A" },
  { id: "events", label: "Events", marker: "E" },
  { id: "imports", label: "Import Logs", marker: "I" }
];

const adminItems: Array<{ id: PageName; label: string; marker: string }> = [
  { id: "users", label: "Users", marker: "U" },
  { id: "audit", label: "Audit Log", marker: "L" }
];

export function Sidebar({ activePage, user, onNavigate }: SidebarProps) {
  const items =
    user.role === "admin"
      ? [...investigationItems, ...adminItems]
      : investigationItems;
  return (
    <aside className="sidebar">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">AI</span>
        <div>
          <span className="brand-eyebrow">Security operations</span>
          <strong>Threat Log Analyzer</strong>
        </div>
      </div>
      <nav aria-label="Primary navigation" className="sidebar-nav">
        {items.map((item) => (
          <button
            className={`nav-item ${activePage === item.id ? "active" : ""}`}
            key={item.id}
            onClick={() => onNavigate(item.id)}
            type="button"
            aria-current={activePage === item.id ? "page" : undefined}
          >
            <span className="nav-marker" aria-hidden="true">{item.marker}</span>
            {item.label}
          </button>
        ))}
      </nav>
      <div className="sidebar-footer user-sidebar-footer">
        <span className="pulse-dot" aria-hidden="true" />
        <span>{user.display_name}</span>
        <small>{user.role}</small>
      </div>
    </aside>
  );
}
