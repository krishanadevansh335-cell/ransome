// Instrument Panel Editorial: event streams arrive as evidence along one continuous signal rail.

import {
    ArrowUpRight,
    FilePenLine,
    FilePlus2,
    FileWarning,
    RefreshCcw,
} from "lucide-react";

const icons: Record<string, any> = {
    MODIFY: FilePenLine,
    MODIFIED: FilePenLine,
    CREATE: FilePlus2,
    CREATED: FilePlus2,
    RENAME: RefreshCcw,
    RENAMED: RefreshCcw,
    DELETE: FileWarning,
    DELETED: FileWarning,
};

export function canonicalEventType(typeOrEvent: any): "CREATED" | "MODIFIED" | "RENAMED" | "DELETED" {
    const raw = typeof typeOrEvent === "string"
        ? typeOrEvent
        : typeOrEvent?.event_type ?? (typeOrEvent?.type !== "filesystem_event" ? typeOrEvent?.type : undefined) ?? "";
    const clean = String(raw).trim().toUpperCase();

    if (clean === "RENAMED" || clean === "RENAME" || clean === "MOVED" || clean === "MOVE") {
        return "RENAMED";
    }
    if (clean === "CREATED" || clean === "CREATE" || clean === "CREATION") {
        return "CREATED";
    }
    if (clean === "DELETED" || clean === "DELETE" || clean === "DELETION") {
        return "DELETED";
    }
    return "MODIFIED";
}

export const displayFilterLabels: Record<string, string> = {
    CREATED: "CREATE",
    MODIFIED: "MODIFY",
    RENAMED: "RENAME",
    DELETED: "DELETE",
};

export function normalizeEventType(event: any): string {
    const canonical = canonicalEventType(event);
    return displayFilterLabels[canonical] ?? canonical;
}

export default function LiveEventStream({
    events,
    filter = "ALL",
    onFilter,
}: any) {
    const safeEvents = Array.isArray(events)
        ? events
        : [];

    const filtered =
        filter === "ALL"
            ? safeEvents
            : safeEvents.filter((event: any) => {
                if (filter === "SUSPICIOUS") {
                    return event.risk !== "safe";
                }

                const eventCanonical = canonicalEventType(event);
                const filterCanonical = canonicalEventType(filter);
                return eventCanonical === filterCanonical;
            });

    return (
        <section className="stream-panel panel-line">
            <div className="panel-heading">
                <div>
                    <div className="section-kicker">
                        <span className="signal-dot blue" />
                        Live activity stream
                    </div>

                    <h2>Filesystem events</h2>
                </div>

                <span className="event-count">
                    SHOWING {filtered.length} {filtered.length === 1 ? "EVENT" : "EVENTS"}
                </span>
            </div>


            {onFilter && (
                <div className="stream-filters">
                    {[
                        "ALL",
                        "CREATE",
                        "MODIFY",
                        "RENAME",
                        "DELETE",
                        "SUSPICIOUS",
                    ].map((item) => (
                        <button
                            key={item}
                            className={
                                filter === item
                                    ? "active"
                                    : ""
                            }
                            onClick={() =>
                                onFilter(item)
                            }
                        >
                            {item}
                        </button>
                    ))}
                </div>
            )}

            <div className="event-list">
                {filtered.map(
                    (
                        event: any,
                        index: number
                    ) => {
                        const canonical = canonicalEventType(event);
                        const displayType = displayFilterLabels[canonical] || "MODIFY";
                        const Icon = icons[canonical] || FilePenLine;

                        const src = event.source_path || event.src_path;
                        const dest = event.destination_path || event.dest_path;
                        const srcName = src ? String(src).split(/[/\\]/).pop() : null;
                        const destName = dest ? String(dest).split(/[/\\]/).pop() : null;

                        const fileLabel = (canonical === "RENAMED" && srcName && destName)
                            ? `${srcName} → ${destName}`
                            : (event.file ?? event.file_name ?? "unnamed_file");

                        return (
                            <div
                                className="event-row"
                                key={`${event.id ??
                                    event.time ??
                                    event.timestamp ??
                                    "event"
                                    }-${index}`}
                            >
                                <span className="event-time">
                                    {event.time ?? "—"}
                                </span>

                                <span
                                    className={`event-node ${event.risk ?? "safe"
                                        }`}
                                >
                                    <i />
                                </span>

                                <span
                                    className={`event-type ${event.risk ?? "safe"
                                        }`}
                                >
                                    {displayType}
                                </span>

                                <Icon
                                    className="event-icon"
                                    size={14}
                                />

                                <span className="event-file" title={dest || event.file_path || event.path || fileLabel}>
                                    {fileLabel}
                                </span>

                                <span
                                    className={`event-risk ${event.risk ?? "safe"
                                        }`}
                                >
                                    {(event.risk ??
                                        "safe") === "safe"
                                        ? "NORMAL"
                                        : String(
                                            event.risk
                                        ).toUpperCase()}
                                </span>

                                <ArrowUpRight
                                    className="event-arrow"
                                    size={14}
                                />
                            </div>
                        );
                    }
                )}
            </div>

            <div className="stream-footer">
                <span>
                    <span className="pulse-line" />
                    Watchdog is emitting events
                </span>

                <span>Updated 0.4s ago</span>
            </div>
        </section>
    );
}