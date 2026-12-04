// Instrument Panel Editorial: the shell keeps every view inside one connected monitoring environment.
import { useLocation } from "wouter";
import { motion } from "framer-motion";
import TopNav from "./TopNav";

export default function ConsoleShell({ children }: any) {
  const [location, setLocation] = useLocation();

  return (
    <div className="console-app">
      <TopNav
        path={location}
        onNavigate={setLocation}
      />
      <motion.main
        key={location}
        className="console-main"
        initial={{ opacity: 0, y: 5 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ type: "spring", bounce: 0, duration: 0.35 }}
      >
        {children}
      </motion.main>
      <footer className="console-footer">
        <span>
          <b>ARGUS</b> Intelligent Ransomware Detection & Monitoring
        </span>
        <span>Behavior-Based Ransomware Early Detection</span>
        <span>Detect the behavior before the damage.</span>
      </footer>
    </div>
  );
}


