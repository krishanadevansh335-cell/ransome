// Real-Time Socket.IO client service managing WebSocket connection, auto-reconnect, and event subscriptions.
import { io, Socket } from "socket.io-client";

const SOCKET_URL = import.meta.env.VITE_SOCKET_URL || "http://127.0.0.1:5000";

class SocketService {
  private socket: Socket | null = null;
  private listeners: Set<(data: any) => void> = new Set();

  constructor() {
    this.connect();
  }

  public connect() {
    if (this.socket && this.socket.connected) {
      return;
    }

    try {
      this.socket = io(SOCKET_URL, {
        transports: ["websocket", "polling"],
        reconnection: true,
        reconnectionAttempts: Infinity,
        reconnectionDelay: 1000,
        reconnectionDelayMax: 5000,
        timeout: 20000,
      });

      this.socket.on("connect", () => {
        console.log("[WebSocket] Connected to Flask real-time server");
      });

      this.socket.on("disconnect", (reason) => {
        console.warn("[WebSocket] Disconnected:", reason);
      });

      this.socket.on("connect_error", (error) => {
        console.warn("[WebSocket] Connection error:", error.message);
      });

      // Unified event handler for all real-time payload types
      this.socket.on("realtime_event", (data: any) => {
        this.notifyListeners(data);
      });

      this.socket.on("filesystem_event", (data: any) => {
        this.notifyListeners(data);
      });

      this.socket.on("prediction_event", (data: any) => {
        this.notifyListeners(data);
      });

      this.socket.on("threat_alert", (data: any) => {
        this.notifyListeners(data);
      });

      this.socket.on("status_change", (data: any) => {
        this.notifyListeners(data);
      });

    } catch (err) {
      console.warn("[WebSocket] Initialization failed:", err);
    }
  }

  public subscribe(callback: (data: any) => void): () => void {
    this.listeners.add(callback);
    return () => {
      this.listeners.delete(callback);
    };
  }

  private recentEventKeys = new Set<string>();

  private notifyListeners(data: any) {
    const key = data?.id || data?.alert_id || (data?.incident_id && data?.timestamp ? `${data.incident_id}:${data.timestamp}` : null);
    if (key) {
      if (this.recentEventKeys.has(String(key))) return;
      this.recentEventKeys.add(String(key));
      if (this.recentEventKeys.size > 200) {
        const first = this.recentEventKeys.values().next().value;
        if (first) this.recentEventKeys.delete(first);
      }
    }
    this.listeners.forEach((listener) => {
      try {
        listener(data);
      } catch (err) {
        console.error("[WebSocket] Listener error:", err);
      }
    });
  }

  public disconnect() {
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
  }
}

export const socketService = new SocketService();
