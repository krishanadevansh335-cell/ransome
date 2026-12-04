// Instrument Panel Editorial: monitored locations are shown as living activity bands with clear distinction between active and previous targets.
import { FolderOpen } from "lucide-react";

export default function LocationActivity({ locations }: any) {
  const locList = Array.isArray(locations) && locations.length > 0
    ? locations
    : [{ name: "test_folder", path: "monitoring/test_folder", state: "active", label: "ACTIVE", value: 100, is_active: true }];

  return (
    <section className="locations-panel panel-line">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">
            <span className="signal-dot blue" /> System activity map
          </div>
          <h2>Monitored locations</h2>
        </div>
        <span className="model-live" style={{ fontSize: "8px" }}>
          <i /> RECENT TARGETS
        </span>
      </div>

      <div className="location-list" style={{ display: "grid", gap: "10px" }}>
        {locList.map((location: any, index: number) => {
          const isActive = location.is_active || location.state === "active" || index === 0;
          return (
            <div
              key={`${location.path || location.name}-${index}`}
              style={{
                display: "grid",
                gridTemplateColumns: "minmax(0, 1.2fr) minmax(80px, 1fr) auto",
                gap: "14px",
                alignItems: "center",
                opacity: isActive ? 1 : 0.65,
                transition: "opacity 0.2s ease",
                padding: "8px 0",
              }}
            >
              {/* Directory Name and Truncated Path */}
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  minWidth: 0,
                }}
              >
                <FolderOpen size={16} color={isActive ? "var(--blue)" : "#64748b"} style={{ flexShrink: 0 }} />
                <div style={{ display: "flex", flexDirection: "column", minWidth: 0, overflow: "hidden" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span
                      style={{
                        fontWeight: isActive ? 600 : 400,
                        color: isActive ? "#f8fafc" : "#94a3b8",
                        fontSize: "13px",
                        whiteSpace: "nowrap",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      {location.name}
                    </span>
                    <i
                      style={{
                        display: "inline-block",
                        width: 6,
                        height: 6,
                        borderRadius: "50%",
                        background: isActive ? "var(--safe)" : "#64748b",
                        flexShrink: 0,
                      }}
                    />
                  </div>
                  {location.path && (
                    <small
                      style={{
                        fontSize: "10px",
                        fontFamily: '"IBM Plex Mono", monospace',
                        color: "#64748b",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        marginTop: 2,
                        display: "block",
                      }}
                      title={location.path}
                    >
                      {location.path}
                    </small>
                  )}
                </div>
              </div>

              {/* Activity Bar */}
              <div
                className="location-bar"
                style={{
                  height: "4px",
                  background: "rgba(255, 255, 255, 0.05)",
                  borderRadius: "2px",
                  overflow: "hidden",
                  opacity: isActive ? 1 : 0.2,
                  minWidth: 0,
                }}
              >
                <span
                  style={{
                    display: "block",
                    height: "100%",
                    width: isActive ? `${Math.min(Math.max(location.value || 85, 20), 100)}%` : "0%",
                    background: isActive ? "var(--blue)" : "#334155",
                    borderRadius: "2px",
                    transition: "width 0.3s ease",
                  }}
                />
              </div>

              {/* Status Badge */}
              <span
                style={{
                  fontSize: "10px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  padding: "3px 8px",
                  border: isActive ? "1px solid rgba(112, 214, 160, 0.4)" : "1px solid rgba(255, 255, 255, 0.1)",
                  color: isActive ? "var(--safe)" : "#64748b",
                  background: isActive ? "rgba(112, 214, 160, 0.08)" : "transparent",
                  borderRadius: "2px",
                  textTransform: "uppercase",
                  letterSpacing: "0.04em",
                  whiteSpace: "nowrap",
                  flexShrink: 0,
                }}
              >
                {isActive ? "ACTIVE" : "PREVIOUS"}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}


