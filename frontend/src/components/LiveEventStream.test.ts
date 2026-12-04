import { describe, it, expect } from "vitest";
import { canonicalEventType, displayFilterLabels, normalizeEventType } from "./LiveEventStream";

describe("LiveEventStream normalization and filtering", () => {
  it("maps various rename representations to canonical RENAMED", () => {
    expect(canonicalEventType("RENAME")).toBe("RENAMED");
    expect(canonicalEventType("RENAMED")).toBe("RENAMED");
    expect(canonicalEventType("MOVED")).toBe("RENAMED");
    expect(canonicalEventType("MOVE")).toBe("RENAMED");
    expect(canonicalEventType({ event_type: "RENAMED" })).toBe("RENAMED");
    expect(canonicalEventType({ type: "MOVED" })).toBe("RENAMED");
    expect(canonicalEventType({ event_type: "MOVED" })).toBe("RENAMED");
  });

  it("maps create, modify, delete appropriately", () => {
    expect(canonicalEventType("CREATE")).toBe("CREATED");
    expect(canonicalEventType("CREATED")).toBe("CREATED");
    expect(canonicalEventType("MODIFY")).toBe("MODIFIED");
    expect(canonicalEventType("MODIFIED")).toBe("MODIFIED");
    expect(canonicalEventType("DELETE")).toBe("DELETED");
    expect(canonicalEventType("DELETED")).toBe("DELETED");
  });

  it("handles filter matching consistently", () => {
    const rawRenameEvent = {
      id: "evt-1",
      event_type: "RENAMED",
      type: "RENAMED",
      source_path: "C:\\test\\a.txt",
      destination_path: "C:\\test\\a.locked",
      risk: "safe",
    };

    const filterRename = "RENAME";
    const isRenameMatch = canonicalEventType(rawRenameEvent) === canonicalEventType(filterRename);
    expect(isRenameMatch).toBe(true);

    const filterModify = "MODIFY";
    const isModifyMatch = canonicalEventType(rawRenameEvent) === canonicalEventType(filterModify);
    expect(isModifyMatch).toBe(false);
  });

  it("display label returns RENAME for canonical RENAMED", () => {
    expect(normalizeEventType({ event_type: "RENAMED" })).toBe("RENAME");
    expect(normalizeEventType({ event_type: "MOVED" })).toBe("RENAME");
    expect(displayFilterLabels["RENAMED"]).toBe("RENAME");
  });
});
