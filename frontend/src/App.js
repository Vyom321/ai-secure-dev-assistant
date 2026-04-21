// frontend/src/App.js

import React, { useState } from "react";
import axios from "axios";
import "./App.css";

function App() {
  const API = "https://ai-secure-backend-kd97.onrender.com";

  // AUTH
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [authMode, setAuthMode] = useState("login");

  const [username, setUsername] = useState("");
  const [userEmail, setUserEmail] = useState("");

  const [signupName, setSignupName] = useState("");
  const [signupEmail, setSignupEmail] = useState("");
  const [signupPassword, setSignupPassword] = useState("");

  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");

  // APP
  const [prompt, setPrompt] = useState("");

  const [code, setCode] = useState("");
  const [report, setReport] = useState("");
  const [fixed, setFixed] = useState("");
  const [explain, setExplain] = useState("");
  const [attack, setAttack] = useState("");

  const [history, setHistory] = useState([]);

  const [score, setScore] = useState("0");
  const [risk, setRisk] = useState("Unknown");

  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState("code");

  // AUTH
  const signup = async () => {
    try {
      await axios.post(`${API}/signup`, {
        username: signupName,
        email: signupEmail,
        password: signupPassword,
      });
      alert("Signup Successful");
      setAuthMode("login");
    } catch {
      alert("Signup Failed");
    }
  };

  const login = async () => {
    try {
      const res = await axios.post(`${API}/login`, {
        email: loginEmail,
        password: loginPassword,
      });

      setUsername(res.data.username);
      setUserEmail(res.data.email);
      setIsLoggedIn(true);
    } catch {
      alert("Login Failed");
    }
  };

  const logout = () => {
    setIsLoggedIn(false);
    setUsername("");
    setUserEmail("");
  };

  // HISTORY
  const saveHistory = async (action, content) => {
    try {
      await axios.post(`${API}/save-history`, {
        email: userEmail,
        action,
        content,
      });
    } catch {}
  };

  const loadHistory = async () => {
    try {
      const res = await axios.get(`${API}/history/${userEmail}`);
      setHistory(res.data);
      setTab("history");
    } catch {
      alert("History load failed");
    }
  };

  // DOWNLOAD PDF
  const downloadPDF = () => {
    window.open(`${API}/download-report/${username}`, "_blank");
  };

  // API RUNNER
  const runApi = async (endpoint, body, field, nextTab) => {
    try {
      setLoading(true);
      setTab(nextTab);

      const res = await axios.post(`${API}${endpoint}`, body);

      if (field === "code") {
        setCode(res.data.code);
        saveHistory("Generate Code", res.data.code);
      }

      if (field === "report") {
        const txt = res.data.security_report;
        setReport(txt);

        const s = txt.match(/Score:\s*(\d+)/i);
        const r = txt.match(/Risk:\s*(Low|Medium|High)/i);

        if (s) setScore(s[1]);
        if (r) setRisk(r[1]);

        saveHistory("Security Scan", txt);
      }

      if (field === "fixed") {
        setFixed(res.data.fixed_result);
        saveHistory("Fix Code", res.data.fixed_result);
      }

      if (field === "explain") {
        setExplain(res.data.explanation);
        saveHistory("Explain Code", res.data.explanation);
      }

      if (field === "attack") {
        setAttack(res.data.attack_report);
        saveHistory("Attack Simulation", res.data.attack_report);
      }
    } catch {
      alert("Backend Error");
    } finally {
      setLoading(false);
    }
  };

  const output = () => {
    if (tab === "code") return code;
    if (tab === "security") return report;
    if (tab === "fixed") return fixed;
    if (tab === "explain") return explain;
    if (tab === "attack") return attack;
    return "";
  };

  // LOGIN PAGE
  if (!isLoggedIn) {
    return (
      <div className="authPage">
        <div className="authCard">
          <h1>⚡ DevSec AI</h1>
          <p>AI Secure Developer Platform</p>

          <div className="switchBtns">
            <button onClick={() => setAuthMode("login")}>Login</button>
            <button onClick={() => setAuthMode("signup")}>Signup</button>
          </div>

          {authMode === "login" ? (
            <>
              <input placeholder="Email" onChange={(e) => setLoginEmail(e.target.value)} />
              <input type="password" placeholder="Password" onChange={(e) => setLoginPassword(e.target.value)} />
              <button className="fullBtn" onClick={login}>Login</button>
            </>
          ) : (
            <>
              <input placeholder="Username" onChange={(e) => setSignupName(e.target.value)} />
              <input placeholder="Email" onChange={(e) => setSignupEmail(e.target.value)} />
              <input type="password" placeholder="Password" onChange={(e) => setSignupPassword(e.target.value)} />
              <button className="fullBtn" onClick={signup}>Signup</button>
            </>
          )}
        </div>
      </div>
    );
  }

  // DASHBOARD
  return (
    <div className="layout">
      <aside className="sidebar">
        <h1 className="logo">⚡ DevSec AI</h1>

        <div className="navBox">
          <div className="navItem activeNav">Dashboard</div>
          <div className="navItem" onClick={loadHistory}>History</div>
          <div className="navItem" onClick={downloadPDF}>PDF Report</div>
        </div>

        <button className="logoutBtn" onClick={logout}>Logout</button>
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <h2>Welcome, {username}</h2>
            <p>Build • Scan • Fix • Simulate</p>
          </div>
        </div>

        <div className="glassPanel">
          <textarea
            placeholder="Build secure login system in Flask"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
          />

          <div className="btnWrap">
            <button onClick={() => runApi("/generate-code", { prompt }, "code", "code")}>Generate</button>
            <button onClick={() => runApi("/scan-security", { code }, "report", "security")}>Scan</button>
            <button onClick={() => runApi("/fix-code", { code }, "fixed", "fixed")}>Fix</button>
            <button onClick={() => runApi("/explain-code", { code }, "explain", "explain")}>Explain</button>
            <button onClick={() => runApi("/simulate-attack", { code }, "attack", "attack")}>Hacker</button>
          </div>
        </div>

        <div className="grid3">
          <div className="statCard">
            <span>Security Score</span>
            <h3>{score}/100</h3>
          </div>

          <div className="statCard">
            <span>Risk Level</span>
            <h3>{risk}</h3>
          </div>

          <div className="statCard">
            <span>User</span>
            <h3>{username}</h3>
          </div>
        </div>

        {tab === "history" ? (
          <div className="historyBox">
            <h2>Saved History</h2>

            {history.map((item, index) => (
              <div className="historyCard" key={index}>
                <h3>{item.action}</h3>
                <pre>{item.content}</pre>
              </div>
            ))}
          </div>
        ) : (
          <>
            <div className="tabs">
              <button onClick={() => setTab("code")}>Code</button>
              <button onClick={() => setTab("security")}>Security</button>
              <button onClick={() => setTab("fixed")}>Fixed</button>
              <button onClick={() => setTab("explain")}>Explain</button>
              <button onClick={() => setTab("attack")}>Attack</button>
            </div>

            <div className="codePanel">
              {loading ? <div className="loader">Processing...</div> : <pre>{output()}</pre>}
            </div>
          </>
        )}
      </main>
    </div>
  );
}

export default App;