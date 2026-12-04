import { useCallback, useEffect, useState } from "react";
import {
    Activity,
    Gauge,
    ShieldCheck,
    Timer,
} from "lucide-react";

import LiveEventStream, { canonicalEventType } from "../components/LiveEventStream";

import SignalRail from "../components/SignalRail";

import {
    getLiveEvents,
    getMonitoringState,
    formatEventTime,
} from "../services/monitoringApi";

import { getLatestPrediction } from "../services/predictionApi";
import { socketService } from "../services/socketService";


type MonitorFilter =
    | "ALL"
    | "CREATE"
    | "MODIFY"
    | "RENAME"
    | "DELETE"
    | "SUSPICIOUS";


function normalizeEvent(raw: any, fallbackRiskScore = 0) {
    const item = raw?.event ? { ...raw.event, ...raw } : raw;
    const eventType = canonicalEventType(
        item?.event_type ??
        (item?.type !== "filesystem_event" ? item?.type : undefined) ??
        "MODIFIED"
    );

    const riskScore = Number(
        item?.risk_score ??
        fallbackRiskScore ??
        0
    );

    const sourcePath = item?.source_path || item?.src_path || null;
    const destPath = item?.destination_path || item?.dest_path || null;
    const filePath = destPath || item?.file_path || item?.path || sourcePath || "";
    const fileName = item?.file_name || item?.file || (filePath ? filePath.split(/[/\\]/).pop() : "unnamed_file");

    return {
        ...item,

        id:
            item?.id ??
            `socket-${Date.now()}-${Math.random()
                .toString(16)
                .slice(2)}`,

        file: fileName,
        file_name: fileName,

        path: filePath,
        file_path: filePath,

        source_path: sourcePath,
        src_path: sourcePath,
        destination_path: destPath,
        dest_path: destPath,

        type: eventType,
        event_type: eventType,

        time: formatEventTime(item?.timestamp),

        timestamp:
            item?.timestamp ??
            new Date().toISOString(),

        risk_score: riskScore,

        risk:
            item?.risk ??
            (
                riskScore >= 70
                    ? "threat"
                    : riskScore >= 40
                        ? "suspicious"
                        : "safe"
            ),
    };
}


export default function LiveMonitoring() {
    const [filter, setFilter] =
        useState<MonitorFilter>("ALL");

    const [events, setEvents] =
        useState<any[]>([]);


    const [state, setState] =
        useState<any>(null);

    const [pred, setPred] =
        useState<any>(null);

    const [error, setError] =
        useState(false);


    // ----------------------------------------------------------
    // REST DATA LOAD
    // ----------------------------------------------------------

    const load = useCallback(async () => {
        try {
            const [eventResponse, monitorState, prediction] =
                await Promise.all([
                    getLiveEvents(50),
                    getMonitoringState(),
                    getLatestPrediction(),
                ]);

            const predictionRisk = Number(
                prediction?.risk_score ??
                monitorState?.risk_score ??
                0
            );

            const normalizedEvents = (
                eventResponse?.events ?? []
            ).map((event: any) =>
                normalizeEvent(
                    event,
                    predictionRisk
                )
            );

            setEvents(normalizedEvents);
            setState(monitorState);
            setPred(prediction);

            setError(
                Boolean(
                    eventResponse?.error ||
                    monitorState?.error ||
                    prediction?.error
                )
            );
        } catch (err) {
            console.error(
                "[LiveMonitoring] Failed loading live data:",
                err
            );

            setError(true);
        }
    }, []);


    // ----------------------------------------------------------
    // REST POLLING + SOCKET.IO
    // ----------------------------------------------------------

    useEffect(() => {
        load();

        const interval = window.setInterval(
            load,
            5000
        );

        const unsubscribe =
            socketService.subscribe(
                (payload: any) => {
                    if (!payload) {
                        return;
                    }

                    // --------------------------------------------------
                    // REAL WATCHDOG EVENT
                    // --------------------------------------------------

                    if (
                        payload?.type ===
                        "filesystem_event" ||
                        payload?.event
                    ) {
                        const rawEvent =
                            payload?.event ??
                            payload;

                        const normalized =
                            normalizeEvent(
                                rawEvent,
                                Number(
                                    pred?.risk_score ??
                                    state?.risk_score ??
                                    0
                                )
                            );

                        setEvents(
                            (previousEvents) => {
                                /*
                                 * Socket.IO can deliver an event before the next
                                 * REST refresh. Keep it immediately visible.
                                 *
                                 * If the same backend ID already exists, replace
                                 * it instead of duplicating it.
                                 */
                                const withoutDuplicate =
                                    previousEvents.filter(
                                        (event) =>
                                            event.id !==
                                            normalized.id
                                    );

                                return [
                                    normalized,
                                    ...withoutDuplicate,
                                ].slice(0, 50);
                            }
                        );
                    }

                    // --------------------------------------------------
                    // REAL LAYER 3/4/5 PREDICTION
                    // --------------------------------------------------

                    if (
                        payload?.type ===
                        "prediction"
                    ) {
                        setPred(
                            (previous: any) => ({
                                ...previous,
                                ...payload,
                            })
                        );
                    }

                    // --------------------------------------------------
                    // OPTIONAL STATUS UPDATE
                    // --------------------------------------------------

                    if (
                        payload?.type ===
                        "status_change"
                    ) {
                        setState(
                            (previous: any) => ({
                                ...previous,
                                ...payload,
                            })
                        );
                    }
                }
            );

        return () => {
            window.clearInterval(
                interval
            );

            unsubscribe();
        };
    }, [load]);


    // ----------------------------------------------------------
    // DISPLAY VALUES
    // ----------------------------------------------------------

    const risk = Number(
        pred?.risk_score ??
        state?.risk_score ??
        0
    );

    const confidence =
        pred?.confidence ??
        state?.confidence ??
        null;


    const riskLevel =
        pred?.risk_level ??
        state?.risk_level ??
        "LOW";


    // ----------------------------------------------------------
    // UI
    // ----------------------------------------------------------

    return (
        <div className="page-wrap monitor-page instrument-canvas">

            <SignalRail
                active={1}
                labels={[
                    "LIVE",
                    "FILTER",
                    "RATE",
                    "WATCHDOG",
                ]}
            />

            <div className="page-intro">

                <div>
                    <span className="page-index">
                        02 / MONITOR
                    </span>

                    <h2>
                        Filesystem event stream
                    </h2>

                    <p>
                        A real-time view of every filesystem action observed by Watchdog.
                    </p>
                </div>

                <div className="monitor-cursor">

                    {!error ? (
                        <span className="live-badge">
                            REAL-TIME
                        </span>
                    ) : (
                        <span className="error-badge">
                            OFFLINE
                        </span>
                    )}

                    <span className="pulse-dot" />

                    streaming

                </div>

            </div>


            <div className="monitor-layout">

                <div className="terminal-frame">

                    <div className="terminal-bar">
                        <span>
                            <i />
                            WATCHDOG / FS-EVENTS
                        </span>

                        <span>
                            REAL-TIME STREAM
                        </span>
                    </div>


                    <LiveEventStream
                        events={events}
                        filter={filter}
                        onFilter={(nextFilter: MonitorFilter) => {
                            setFilter(nextFilter);
                        }}
                    />

                </div>


                <aside className="readout-column">

                    <div className="readout-title">
                        Current telemetry
                    </div>


                    {/* 1. Watchdog status */}
                    <div className="big-readout">

                        <span>
                            <ShieldCheck size={14} />
                            Watchdog status
                        </span>

                        <strong
                            className={
                                state?.active
                                    ? "safe text-small"
                                    : "text-small"
                            }
                        >
                            {state?.active
                                ? "RUNNING"
                                : "IDLE"}
                        </strong>

                        <small>
                            {state?.monitored_directory ??
                                "—"}
                        </small>

                    </div>


                    {/* 2. Total events */}
                    <div className="big-readout">

                        <span>
                            <Activity size={14} />
                            Total events
                        </span>

                        <strong>
                            {state?.total_events_observed ?? state?.event_count ?? events.length}
                        </strong>

                        <small>
                            observed (current session)
                        </small>

                    </div>



                    {/* 3. Risk score */}
                    <div className="big-readout">

                        <span>
                            <Gauge size={14} />
                            Risk score
                        </span>

                        <strong
                            className={
                                risk >= 70
                                    ? "threat"
                                    : "safe"
                            }
                        >
                            {Math.round(risk)}
                        </strong>

                        <small>
                            {riskLevel}
                        </small>

                    </div>


                    {/* 4. ML confidence */}
                    <div className="big-readout">

                        <span>
                            <Timer size={14} />
                            ML confidence
                        </span>

                        <strong>
                            {confidence == null
                                ? "—"
                                : `${Number(
                                    confidence
                                ).toFixed(1)}%`}
                        </strong>

                        <small>
                            {pred?.model ??
                                "RandomForestClassifier"}
                        </small>

                    </div>

                </aside>

            </div>

        </div>
    );
}