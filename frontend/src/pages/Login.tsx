// Instrument Panel Editorial: access entry is concise, technical, and connects to Flask backend authentication.
import { useState } from "react";
import { ArrowRight, LockKeyhole, UserPlus, LogIn, AlertCircle } from "lucide-react";
import { useLocation } from "wouter";
import { loginUser, registerUser } from "../services/authApi";

export default function Login() {
  const [, setLocation] = useLocation();
  const [isRegisterMode, setIsRegisterMode] = useState(false);
  const [name, setName] = useState("Security Analyst");
  const [email, setEmail] = useState("analyst@company.com");
  const [password, setPassword] = useState("ransomguard");
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setErrorMsg("");

    try {
      if (isRegisterMode) {
        const res = await registerUser(name, email, password);
        if (res.authenticated || res.token) {
          setLocation("/");
        } else {
          setErrorMsg(res.error || "Registration failed");
        }
      } else {
        const res = await loginUser(email, password);
        if (res.authenticated || res.token) {
          setLocation("/");
        } else {
          setErrorMsg(res.error || "Invalid credentials");
        }
      }
    } catch (err: any) {
      setErrorMsg(err.message || "Authentication server error");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-visual">
        <div className="login-grid" />
        <div className="login-copy">
          <span>ARGUS / 01</span>
          <h1>Detect the behavior<br /><em>before the damage.</em></h1>
          <p>Behavior-based ransomware early detection for the systems you need to keep moving.</p>
        </div>
        <div className="login-foot">SECURE OBSERVABILITY / MLRAN + WATCHDOG</div>
      </div>
      <div className="login-form-wrap">
        <form className="login-form" onSubmit={handleSubmit}>
          <div className="login-brand">
            <div className="brand-symbol">RG</div>
            <strong>ARGUS <span>AI</span></strong>
          </div>
          <span className="page-index">{isRegisterMode ? "CREATE AN ACCOUNT" : "SIGN IN TO CONSOLE"}</span>
          <h2>{isRegisterMode ? "Register new analyst" : "Resume monitoring"}</h2>
          <p>{isRegisterMode ? "Set up your security analyst profile." : "Use the console to explore live behavior intelligence."}</p>

          {errorMsg && (
            <div style={{ background: "rgba(239, 68, 68, 0.15)", border: "1px solid rgba(239, 68, 68, 0.4)", color: "#f87171", padding: "8px 12px", borderRadius: "6px", fontSize: "12px", marginBottom: "12px", display: "flex", alignItems: "center", gap: "6px" }}>
              <AlertCircle size={14} />
              <span>{errorMsg}</span>
            </div>
          )}

          {isRegisterMode && (
            <label>
              Full name
              <input
                type="text"
                placeholder="Security Analyst"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </label>
          )}

          <label>
            Work email
            <input
              type="email"
              placeholder="analyst@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </label>

          <label>
            Access key
            <div className="password-input">
              <input
                type="password"
                placeholder="••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <LockKeyhole size={15} />
            </div>
          </label>

          <button type="submit" disabled={loading} style={{ opacity: loading ? 0.7 : 1, cursor: loading ? "wait" : "pointer" }}>
            {loading ? (isRegisterMode ? "Registering..." : "Authenticating...") : (
              <>
                {isRegisterMode ? "Create account" : "Enter console"} <ArrowRight size={16} />
              </>
            )}
          </button>

          <div style={{ marginTop: "12px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <button
              type="button"
              onClick={() => { setIsRegisterMode(!isRegisterMode); setErrorMsg(""); }}
              style={{ background: "transparent", border: "none", color: "#60a5fa", fontSize: "12px", cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "4px" }}
            >
              {isRegisterMode ? <LogIn size={13} /> : <UserPlus size={13} />}
              {isRegisterMode ? "Already registered? Sign in" : "Need an account? Register"}
            </button>
          </div>

          <div className="login-demo-note">
            <i /> CONNECTED BACKEND <span>Data is stored safely in MySQL database.</span>
          </div>
        </form>
      </div>
    </div>
  );
}
