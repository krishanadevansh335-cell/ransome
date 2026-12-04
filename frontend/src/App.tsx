// Instrument Panel Editorial: behavior first, state-led color, connected surface, calm under pressure.
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ThemeProvider } from "./contexts/ThemeContext";
import { Route, Switch, useLocation } from "wouter";
import ConsoleShell from "./components/ConsoleShell";
import Dashboard from "./pages/Dashboard";
import LiveMonitoring from "./pages/LiveMonitoring";
import MLEngine from "./pages/MLEngine";
import Detection from "./pages/Detection";
import History from "./pages/History";
import Settings from "./pages/Settings";
import ArgusApp from "./argus/SocConsole";
import { createArgusAdapter } from "./services/argusAdapter";
import { demoPhases } from "./data/mockData";

if (typeof window !== "undefined" && !window.argusAdapter) {
  window.argusAdapter = createArgusAdapter();
}

const DemoContext = createContext<any>(null);
export const useDemo = () => useContext(DemoContext);

function DemoProvider({ children }: any) {
  const [phase, setPhase] = useState(0);
  const [demoRunning, setDemoRunning] = useState(false);
  const [threatVisible, setThreatVisible] = useState(false);
  const current = demoPhases[phase];

  useEffect(() => {
    if (!demoRunning) return;
    if (phase >= demoPhases.length - 1) {
      setDemoRunning(false);
      setThreatVisible(true);
      return;
    }
    const timer = window.setTimeout(() => setPhase((value) => value + 1), 1200);
    return () => window.clearTimeout(timer);
  }, [demoRunning, phase]);

  const runDemo = async () => {
    setPhase(0);
    setThreatVisible(false);
    setDemoRunning(true);
    try {
      await fetch("http://127.0.0.1:5000/api/demo/run", { method: "POST" });
    } catch (err) {
      console.warn("Backend demo API call:", err);
    }
  };

  const stopDemo = async () => {
    setDemoRunning(false);
    setPhase(0);
    setThreatVisible(false);
    try {
      await fetch("http://127.0.0.1:5000/api/demo/reset", { method: "POST" });
    } catch (err) {
      console.warn("Backend demo reset API call:", err);
    }
  };

  const dismissThreat = () => {
    setThreatVisible(false);
    setPhase(0);
  };

  const value = useMemo(
    () => ({
      risk: current.risk,
      confidence: current.confidence,
      stage: current.stage,
      demoRunning,
      threatVisible,
      runDemo,
      stopDemo,
      dismissThreat,
    }),
    [current, demoRunning, threatVisible]
  );

  return <DemoContext.Provider value={value}>{children}</DemoContext.Provider>;
}

function RoutedConsole() {
  const [, setLocation] = useLocation();

  // If user navigated to /login, immediately redirect to /
  useEffect(() => {
    if (window.location.pathname === "/login") {
      setLocation("/");
    }
  }, [setLocation]);

  return (
    <Switch>
      <Route path="/" component={ArgusApp} />
      <Route path="/argus" component={ArgusApp} />
      <Route>
        <ConsoleShell>
          <Switch>
            <Route path="/legacy" component={Dashboard} />
            <Route path="/monitor" component={LiveMonitoring} />
            <Route path="/ml-engine" component={MLEngine} />
            <Route path="/detection" component={Detection} />
            <Route path="/history" component={History} />
            <Route path="/settings" component={Settings} />
            <Route component={ArgusApp} />
          </Switch>
        </ConsoleShell>
      </Route>
    </Switch>
  );
}


export default function App() {
  return (
    <ThemeProvider defaultTheme="dark">
      <TooltipProvider>
        <Toaster theme="dark" />
        <DemoProvider>
          <RoutedConsole />
        </DemoProvider>
      </TooltipProvider>
    </ThemeProvider>
  );
}
