"use client";

import React, { useState, useEffect, useCallback } from "react";
import { 
  Shield, Code, Globe, AlertTriangle, CheckCircle2, Loader2, 
  Lock, X, LogOut, History, KeyRound, AlertCircle, FileText, Zap, Server, Target, Cpu, Copy, UploadCloud
} from "lucide-react";
import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";

// We will use dynamic import for JSZip to handle missing dependency gracefully
// import JSZip from "jszip"; 

const API_BASE = "http://localhost:8080";

export default function Home() {
  const [token, setToken] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [username, setUsername] = useState<string>("");
  
  const [activeTab, setActiveTab] = useState<"code" | "url" | "zip" | "admin">("code");
  const [codeInput, setCodeInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [zipFile, setZipFile] = useState<Blob | File | null>(null);
  const [payloadSize, setPayloadSize] = useState<number>(0);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [results, setResults] = useState<any>(null);
  const [showPatched, setShowPatched] = useState(false);
  const [error, setError] = useState("");
  const [isCopied, setIsCopied] = useState(false);
  
  const [authModal, setAuthModal] = useState<"hidden" | "login" | "register" | "verify" | "admin_request" | "admin_verify">("hidden");
  
  const [loginIdentifier, setLoginIdentifier] = useState("");
  const [loginPass, setLoginPass] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regUser, setRegUser] = useState("");
  const [regPass, setRegPass] = useState("");
  const [verifyEmailParam, setVerifyEmailParam] = useState("");
  const [verifyCode, setVerifyCode] = useState("");
  const [authMessage, setAuthMessage] = useState({ text: "", type: "" });
  const [isAuthenticating, setIsAuthenticating] = useState(false);

  const [adminLogs, setAdminLogs] = useState<any[]>([]);
  const [isLoadingLogs, setIsLoadingLogs] = useState(false);
  const [isMounted, setIsMounted] = useState(false);
  const [isJszipReady, setIsJszipReady] = useState(true); // Default to true, we check during usage

  useEffect(() => {
    // RESET ALL STATE ON TAB CHANGE
    setResults(null);
    setError("");
    setScanProgress(0);
    // Note: inputs are preserved for user convenience if they switch back, but results are cleared
  }, [activeTab]);

  useEffect(() => {
    setIsMounted(true);
    const savedToken = localStorage.getItem("auth_token_v3");
    const savedUser = localStorage.getItem("auth_user_v3");
    const savedAdmin = localStorage.getItem("is_admin_v3");
    if (savedToken && savedUser) {
      setToken(savedToken);
      setUsername(savedUser);
      if (savedAdmin === "true") setIsAdmin(true);
    }
  }, []);

  const handleLogout = useCallback(() => {
    localStorage.removeItem("auth_token_v3");
    localStorage.removeItem("auth_user_v3");
    localStorage.removeItem("is_admin_v3");
    setToken(null);
    setUsername("");
    setIsAdmin(false);
    setActiveTab("code");
    setResults(null);
    setAuthMessage({ text: "", type: "" });
  }, []);

  const handleCopyCode = async () => {
    if (results?.remediated_code) {
      await navigator.clipboard.writeText(results.remediated_code);
      setIsCopied(true);
      setTimeout(() => setIsCopied(false), 2000);
    }
  };

  const showAlert = (text: string, type: "error" | "success" | "info") => {
    setAuthMessage({ text, type });
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsAuthenticating(true);
    try {
      const res = await fetch(`${API_BASE}/api/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: regEmail, username: regUser, password: regPass }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Registration failed.");
      
      setVerifyEmailParam(regEmail);
      setAuthModal("verify");
      setRegEmail(""); setRegUser(""); setRegPass("");
      showAlert("Verification code dispatched via SMTP.", "success");
    } catch (err: any) {
      showAlert(err.message || "Failed to fetch from backend", "error");
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleVerification = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsAuthenticating(true);
    try {
      const res = await fetch(`${API_BASE}/api/verify_email`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: verifyEmailParam, code: verifyCode }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Invalid code.");
      
      setAuthModal("login");
      setVerifyCode(""); setVerifyEmailParam("");
      showAlert("Identity verified successfully.", "success");
    } catch (err: any) {
      showAlert(err.message || "Network Error.", "error");
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleUserLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsAuthenticating(true);
    try {
      const res = await fetch(`${API_BASE}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: loginIdentifier, password: loginPass }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Auth Failed.");

      setToken(data.token);
      setUsername(data.username);
      setIsAdmin(false);
      localStorage.setItem("auth_token_v3", data.token);
      localStorage.setItem("auth_user_v3", data.username);
      
      setLoginIdentifier(""); setLoginPass("");
      setAuthModal("hidden");
    } catch (err: any) {
      showAlert("Failed to reach the server. Is the backend running?", "error");
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleAdminRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsAuthenticating(true);
    try {
      const res = await fetch(`${API_BASE}/api/admin/request_code`, { method: "POST" });
      if (!res.ok) throw new Error("Failed to request admin code.");
      
      setAuthModal("admin_verify");
      showAlert("2FA Token dispatched via email.", "success");
    } catch (err: any) {
      showAlert("Failed to reach server.", "error");
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleAdminVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsAuthenticating(true);
    try {
      const res = await fetch(`${API_BASE}/api/admin/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: verifyCode }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Invalid 2FA Code.");

      setToken(data.admin_token);
      setUsername("SysAdmin");
      setIsAdmin(true);
      localStorage.setItem("auth_token_v3", data.admin_token);
      localStorage.setItem("auth_user_v3", "SysAdmin");
      localStorage.setItem("is_admin_v3", "true");
      setVerifyCode("");
      setAuthModal("hidden");
      setActiveTab("admin");
    } catch (err: any) {
      showAlert(err.message, "error");
    } finally {
      setIsAuthenticating(false);
    }
  };

  const loadAdminLogs = useCallback(async () => {
    setIsLoadingLogs(true);
    try {
      const res = await fetch(`${API_BASE}/api/admin/logs`, {
        headers: token ? { "Authorization": `Bearer ${token}` } : {}
      });
      const data = await res.json();
      setAdminLogs(data.logs || []);
    } catch (err) {
      console.error(err);
    } finally {
      setIsLoadingLogs(false);
    }
  }, [token]);

  useEffect(() => {
    if (activeTab === "admin" && isAdmin) loadAdminLogs();
  }, [activeTab, isAdmin, loadAdminLogs]);

  useEffect(() => {
    let interval: NodeJS.Timeout;
    if (isScanning) {
      setScanProgress(0);
      interval = setInterval(() => {
        setScanProgress((prev) => {
          if (prev >= 95) return 95; 
          return prev + Math.floor(Math.random() * 8) + 2; 
        });
      }, 150);
    } else {
      setScanProgress(100);
      setTimeout(() => setScanProgress(0), 500); 
    }
    return () => clearInterval(interval);
  }, [isScanning]);

  const executeScan = async () => {
    if (!token) {
      setAuthModal("login");
      return;
    }
    setError(""); setResults(null); setShowPatched(false); setIsScanning(true);
    setScanProgress(5);
    try {
      const endpoint = activeTab === "code" ? "/api/scan/code" : 
                       activeTab === "url" ? "/api/scan/url" : 
                       "/api/scan/zip";
                       
      let res;
      if (activeTab === "zip") {
        if (!zipFile || zipFile.size < 10) {
          setError("Payload is missing or too small to be valid (< 10 bytes). Please re-upload.");
          setIsScanning(false);
          return;
        }
        console.log("[SCAN] Preparing FormData. Payload size:", zipFile.size, "bytes");
        
        const uploadName = (zipFile instanceof File && zipFile.name) ? zipFile.name : "upload.zip";
        const formData = new FormData();
        formData.append("file", zipFile, uploadName);
        res = await fetch(`${API_BASE}${endpoint}`, {
          method: "POST",
          headers: { "Authorization": `Bearer ${token}` },
          body: formData,
        });
      } else {
         const payload = activeTab === "code" ? { code: codeInput } : { url: urlInput };
         res = await fetch(`${API_BASE}${endpoint}`, {
           method: "POST",
           headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
           body: JSON.stringify(payload),
         });
      }
      
      let data;
      try {
        data = await res.json();
      } catch (e) {
        throw new Error("Failed to process server response. Please ensure the backend is running.");
      }

      if (!res.ok) throw new Error(data.detail || "Unsupported file structure or empty folder.");
      setResults(data);
    } catch (err: any) {
      const errorMsg = err.message.toLowerCase();
      if (
        errorMsg.includes("session expired") || 
        errorMsg.includes("authentication token missing") || 
        errorMsg.includes("invalid session token") ||
        errorMsg.includes("401")
      ) {
         handleLogout();
         setAuthModal("login");
         setError("Your session has expired. Please login again.");
      } else {
         setError(err.message);
      }
    } finally {
      setIsScanning(false);
    }
  };

  const handleFolderUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;

    setError("");
    setResults(null); // RESET PREVIOUS RESULTS
    setPayloadSize(0); // RESET SIZE BEFORE BUNDLE
    setIsScanning(true);
    setScanProgress(5);

    try {
      let JSZip;
      try {
        JSZip = (await import("jszip")).default;
      } catch (e) {
        setIsJszipReady(false);
        throw new Error("JSZip package missing. Run 'run.bat' to install dependencies.");
      }
      
      const zip = new JSZip();
      
      const blacklistedDirs = ['node_modules', '.git', '__pycache__', 'dist', 'build', '.next', '.venv'];
      const binaryExts = ['.png', '.jpg', '.jpeg', '.gif', '.ico', '.pdf', '.exe', '.dll', '.so', '.dylib', '.zip', '.tar', '.gz', '.rar'];
      
      const fileList = Array.from(files);
      
      const validFiles = fileList.filter(file => {
          const path = (file as any).webkitRelativePath || file.name;
          const pathParts = path.split('/');
          const isBlacklisted = pathParts.some((part: string) => blacklistedDirs.includes(part));
          const ext = file.name.substring(file.name.lastIndexOf('.')).toLowerCase();
          return !isBlacklisted && !binaryExts.includes(ext);
      });

      if (validFiles.length === 0) {
        throw new Error("No readable source files found in the selected folder.");
      }

      console.log(`[*] Bundling ${validFiles.length} files...`);

      for (let i = 0; i < validFiles.length; i++) {
        const file = validFiles[i];
        const path = (file as any).webkitRelativePath || file.name;
        
        const buffer = await new Promise<ArrayBuffer>((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = (ev) => resolve(ev.target?.result as ArrayBuffer);
            reader.onerror = () => reject(new Error(`Failed to read file: ${file.name}`));
            reader.readAsArrayBuffer(file);
        });

        if (!buffer || buffer.byteLength === 0) {
             throw new Error(`File structure is empty or unreadable: ${file.name} (0 bytes)`);
        }
        
        console.log(`[ZIP] Adding: ${path} | Size: ${buffer.byteLength} bytes`);
        zip.file(path, new Uint8Array(buffer));
      }

      const content = await zip.generateAsync({ type: "blob" }, (metadata: any) => {
          setScanProgress(Math.floor(metadata.percent)); 
      });

      console.log("[BUNDLE] Generated Blob Size:", content.size, "bytes");

      if (content.size === 0) {
          throw new Error("JSZip generated an empty payload (0 bytes).");
      }
      
      setZipFile(content);
      setPayloadSize(content.size);
      showAlert(`Project Bundled: ${validFiles.length} files (${(content.size / 1024).toFixed(1)} KB) ready.`, "success");
    } catch (err: any) {
      setError(err.message);
      setZipFile(null);
      setPayloadSize(0);
    } finally {
      setIsScanning(false);
    }
  };

  const exportPDF = () => {
    if (!results) return;
    const doc = new jsPDF("p", "pt", "a4");

    // Title
    doc.setFontSize(22);
    doc.setTextColor(40, 40, 40);
    doc.text("POV AI Enterprise - Security Report", 40, 60);

    // Meta Info
    doc.setFontSize(10);
    doc.setTextColor(100, 100, 100);
    doc.text(`Target: ${results.target}`, 40, 85);
    doc.text(`Scan Date: ${new Date().toLocaleString()}`, 40, 100);
    doc.text(`Scan Type: ${activeTab === "code" ? "Static Application Security Testing (SAST)" : "Dynamic Application Security Testing (DAST)"}`, 40, 115);
    
    // Executive Summary
    doc.setFontSize(14);
    doc.setTextColor(40, 40, 40);
    doc.text("Executive Summary", 40, 150);
    
    doc.setFontSize(11);
    doc.setTextColor(60, 60, 60);
    const summaryText = results.issues_found > 0 
      ? `During the automated security assessment, POV AI Enterprise identified ${results.issues_found} potential vulnerabilities within the target scope. These findings span various severity levels and require immediate review to ensure structural integrity and data safety.`
      : `The automated security assessment completed successfully and identified 0 vulnerabilities within the target scope. The infrastructure appears to be secure against the analyzed threat vectors.`;
    const summaryLines = doc.splitTextToSize(summaryText, 515);
    doc.text(summaryLines, 40, 170);

    // Finding Table
    if (results.issues_found > 0) {
      doc.setFontSize(14);
      doc.setTextColor(40, 40, 40);
      doc.text("Vulnerability Findings", 40, 230);

      const tableColumn = ["Severity", "CVSS", "Type", "Confidence", "File"];
      const tableRows = results.vulnerabilities.map((v: any) => [
        v.severity,
        v.cvss.toString(),
        v.type.split(':')[0],
        `${(v.ai_confidence * 100).toFixed(0)}%`,
        v.file_path || "N/A"
      ]);

      autoTable(doc, {
        head: [tableColumn],
        body: tableRows,
        startY: 245,
        theme: 'grid',
        headStyles: { fillColor: [40, 40, 40] },
        columnStyles: {
            0: { fontStyle: 'bold' }
        },
        willDrawCell: function(data) {
          if (data.section === 'body' && data.column.index === 0) {
             const sev = data.cell.raw as string;
             if (sev === 'Critical') data.doc.setTextColor(220, 38, 38);
             else if (sev === 'High') data.doc.setTextColor(234, 88, 12);
             else if (sev === 'Medium') data.doc.setTextColor(217, 119, 6);
             else data.doc.setTextColor(37, 99, 235);
          }
        }
      });

      // Detailed Descriptions
      let currentY = (doc as any).lastAutoTable.finalY + 40;
      doc.setFontSize(14);
      doc.setTextColor(40, 40, 40);
      doc.text("Detailed Remediation", 40, currentY);
      currentY += 20;

      results.vulnerabilities.forEach((v: any, index: number) => {
        if(currentY > 750) {
            doc.addPage();
            currentY = 60;
        }

        doc.setFontSize(11);
        doc.setFont("helvetica", "bold");
        doc.setTextColor(40, 40, 40);
        doc.text(`${index + 1}. ${v.type} (${v.severity} - CVSS ${v.cvss})`, 40, currentY);
        currentY += 20;

        doc.setFont("helvetica", "normal");
        doc.setTextColor(80, 80, 80);
        const descLines = doc.splitTextToSize(`Description: ${v.description}`, 515);
        doc.text(descLines, 40, currentY);
        currentY += descLines.length * 15;

        const remLines = doc.splitTextToSize(`Remediation: ${v.remediation}`, 515);
        doc.text(remLines, 40, currentY);
        currentY += (remLines.length * 15) + 20;
      });
    }

    // Add Signature Footer to all pages
    const pageCount = (doc as any).internal.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
        doc.setPage(i);
        // Draw separator line
        doc.setDrawColor(200, 200, 200);
        doc.setLineWidth(1);
        doc.line(40, 770, 555, 770);
        
        // Footer Text
        doc.setFontSize(9);
        doc.setTextColor(150, 150, 150);
        doc.text("Generated by POV AI Enterprise", 40, 790);
        doc.text("Developer: POV Digital (Ebubekir Güleç)", 40, 805);
        
        doc.setTextColor(37, 99, 235); // Blue color for link
        doc.textWithLink("GitHub: https://github.com/ebubekir-gulec", 40, 820, { url: "https://github.com/ebubekir-gulec" });
    }

    doc.save("POV_Scanner_Report.pdf");
  };

  const formatCWE = (typeStr: string) => {
    const match = typeStr.match(/(CWE-\d+)/i);
    if (match) {
      const cweId = match[1];
      const number = cweId.split('-')[1];
      return (
        <a href={`https://cwe.mitre.org/data/definitions/${number}.html`} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:text-blue-800 hover:underline transition-colors shrink-0 whitespace-nowrap">
          {cweId}
        </a>
      );
    }
    return null;
  };

  const renderSeverity = (sev: string) => {
    switch(sev.toLowerCase()) {
      case 'critical': return 'bg-red-50 text-red-700 border-red-200';
      case 'high': return 'bg-orange-50 text-orange-700 border-orange-200';
      case 'medium': return 'bg-amber-50 text-amber-700 border-amber-200';
      default: return 'bg-blue-50 text-blue-700 border-blue-200';
    }
  };

  if (!isMounted) return null; // Hydration fix: ensures server and first client render match to prevent stale data UI blinking

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 font-sans selection:bg-blue-100 overflow-hidden">
      
      {/* MODALS */}
      {authModal !== "hidden" && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-sm p-4 transition-all">
          <div className="bg-white rounded-2xl shadow-xl w-full max-w-md overflow-hidden relative border border-slate-100">
            <div className={`h-1 w-full ${authModal.includes('admin') ? 'bg-red-500' : 'bg-slate-800'}`}></div>
            <button onClick={() => {setAuthModal("hidden"); setAuthMessage({text:"",type:""});}} className="absolute top-5 right-5 text-slate-400 hover:text-slate-700 transition-colors">
              <X size={20} />
            </button>
            <div className="p-8 pb-10">
              <div className="flex justify-center mb-6">
                <div className={`p-4 rounded-xl border ${authModal.includes('admin') ? 'bg-red-50 border-red-100 text-red-600' : 'bg-slate-50 border-slate-100 text-slate-800'}`}>
                  {authModal.includes('admin') ? <KeyRound size={28} /> : <Shield size={28} />}
                </div>
              </div>

              {authMessage.text && (
                <div className={`p-3 mb-6 rounded-lg text-sm flex items-start gap-2 border ${
                  authMessage.type === "error" ? "bg-red-50 text-red-600 border-red-100" :
                  authMessage.type === "success" ? "bg-emerald-50 text-emerald-600 border-emerald-100" :
                  "bg-blue-50 text-blue-600 border-blue-100"
                }`}>
                  <AlertCircle size={16} className="shrink-0 mt-0.5" />
                  <span>{authMessage.text}</span>
                </div>
              )}

              {/* Login Modal */} 
              {authModal === "login" && (
                <form onSubmit={handleUserLogin} className="space-y-4">
                  <h2 className="text-2xl font-bold text-center mb-1 text-slate-800">Welcome Back</h2>
                  <p className="text-center text-sm text-slate-500 mb-6">Please enter your details to sign in.</p>
                  <div>
                    <input type="text" required value={loginIdentifier} onChange={e => setLoginIdentifier(e.target.value)}
                      className="w-full p-3 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 focus:border-slate-400 outline-none text-sm transition-all" 
                      placeholder="Username or Email" />
                  </div>
                  <div>
                    <input type="password" required value={loginPass} onChange={e => setLoginPass(e.target.value)}
                      className="w-full p-3 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 focus:border-slate-400 outline-none text-sm transition-all" 
                      placeholder="Password" />
                  </div>
                  <button type="submit" disabled={isAuthenticating} className="w-full mt-2 bg-slate-800 hover:bg-slate-700 text-white font-semibold py-3 rounded-lg flex justify-center items-center gap-2 transition-colors text-sm shadow-sm">
                    {isAuthenticating ? <Loader2 size={18} className="animate-spin" /> : "Sign In"}
                  </button>
                  <p className="text-center text-sm text-slate-500 mt-4">Don't have an account? <span onClick={()=>setAuthModal("register")} className="text-slate-800 font-semibold cursor-pointer hover:underline">Sign Up</span></p>
                </form>
              )}

              {/* Register Modal */} 
              {authModal === "register" && (
                <form onSubmit={handleRegister} className="space-y-4">
                  <h2 className="text-2xl font-bold text-center mb-1 text-slate-800">Create Account</h2>
                  <p className="text-center text-sm text-slate-500 mb-6">Register your email to get started.</p>
                  <input type="email" required value={regEmail} onChange={e => setRegEmail(e.target.value)} className="w-full p-3 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 focus:border-slate-400 outline-none text-sm" placeholder="Email Address" />
                  <input type="text" required value={regUser} onChange={e => setRegUser(e.target.value)} className="w-full p-3 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 focus:border-slate-400 outline-none text-sm" placeholder="Username" />
                  <input type="password" required value={regPass} onChange={e => setRegPass(e.target.value)} className="w-full p-3 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 focus:border-slate-400 outline-none text-sm" placeholder="Password" />
                  <button type="submit" disabled={isAuthenticating} className="w-full mt-2 bg-slate-800 hover:bg-slate-700 text-white font-semibold py-3 rounded-lg flex justify-center items-center gap-2 transition-colors text-sm shadow-sm">
                    {isAuthenticating ? <Loader2 size={18} className="animate-spin" /> : "Create Account"}
                  </button>
                  <p className="text-center text-sm text-slate-500 mt-4">Already signed up? <span onClick={()=>setAuthModal("login")} className="text-slate-800 font-semibold cursor-pointer hover:underline">Sign In</span></p>
                </form>
              )}

              {/* Email Verify Modal */} 
              {authModal === "verify" && (
                <form onSubmit={handleVerification} className="space-y-4">
                  <h2 className="text-2xl font-bold text-center mb-1 text-slate-800">Verify Email</h2>
                  <p className="text-center text-sm text-slate-500 mb-6 font-mono text-xs text-wrap leading-relaxed">Enter the 6-digit code sent to <br/><span className="font-bold text-slate-700">{verifyEmailParam}</span></p>
                  <input type="text" required maxLength={6} value={verifyCode} onChange={e => setVerifyCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="w-full p-4 bg-slate-50 border border-slate-200 rounded-lg text-slate-800 text-center text-2xl tracking-[0.5em] font-mono outline-none focus:border-slate-400" 
                    placeholder="000000" />
                  <button type="submit" disabled={isAuthenticating || verifyCode.length !== 6} className="w-full mt-2 bg-slate-800 hover:bg-slate-700 text-white font-semibold py-3 rounded-lg flex justify-center items-center gap-2 transition-colors text-sm">
                    {isAuthenticating ? <Loader2 size={18} className="animate-spin" /> : "Verify Process"}
                  </button>
                </form>
              )}

              {/* Admin Request Modal */} 
              {authModal === "admin_request" && (
                <form onSubmit={handleAdminRequest} className="space-y-4">
                  <h2 className="text-2xl font-bold text-center mb-1 text-slate-800">Admin Login</h2>
                  <p className="text-center text-sm text-slate-500 mb-6">Restricted access.</p>
                  <div className="bg-red-50 border border-red-100 p-4 rounded-lg text-sm text-red-700 mb-4 flex gap-3">
                    <AlertTriangle className="text-red-500 shrink-0 mt-0.5" size={18}/>
                    <p>A 2FA code will be sent to the administrator email.</p>
                  </div>
                  <button type="submit" disabled={isAuthenticating} className="w-full bg-red-600 hover:bg-red-700 text-white font-semibold py-3 rounded-lg flex justify-center items-center gap-2 shadow-sm transition-all">
                    {isAuthenticating ? <Loader2 size={18} className="animate-spin" /> : "Send Admin Code"}
                  </button>
                </form>
              )}

              {/* Admin Verify Modal */} 
              {authModal === "admin_verify" && (
                <form onSubmit={handleAdminVerify} className="space-y-4">
                  <h2 className="text-2xl font-bold text-center mb-1 text-slate-800">Admin Verification</h2>
                  <p className="text-center text-sm text-slate-500 mb-6">Enter the 6-digit admin code.</p>
                  <input type="password" required maxLength={6} value={verifyCode} onChange={e => setVerifyCode(e.target.value.replace(/[^0-9]/g, ''))}
                    className="w-full p-4 bg-red-50/50 border border-red-200 rounded-lg text-red-700 text-center text-2xl tracking-[0.5em] font-mono outline-none focus:border-red-400" 
                    placeholder="000000" />
                  <button type="submit" disabled={isAuthenticating || verifyCode.length !== 6} className="w-full mt-2 bg-red-600 hover:bg-red-700 text-white font-semibold py-3 rounded-lg flex justify-center items-center gap-2 transition-all text-sm shadow-sm">
                    {isAuthenticating ? <Loader2 size={18} className="animate-spin" /> : "Unlock Panel"}
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SECURE CODE MODAL */}
      {showPatched && results?.remediated_code && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-900/60 backdrop-blur-sm p-4 transition-all lg:p-10">
          <div className="bg-slate-900 rounded-2xl shadow-2xl w-full max-w-5xl h-full max-h-[90vh] flex flex-col overflow-hidden relative border border-slate-700 animate-in zoom-in-95 duration-200">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-900/50">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 flex items-center justify-center">
                  <Shield size={16} />
                </div>
                <div>
                  <h3 className="font-bold text-slate-200 text-sm">Remediated Source Code</h3>
                  <p className="text-[10px] text-slate-500">AI-patched version with vulnerabilities removed</p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button 
                  onClick={handleCopyCode} 
                  className={`px-4 py-2 text-xs font-bold rounded-lg border transition-all shadow-sm flex items-center gap-2 ${
                    isCopied ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-400" : "bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700"
                  }`}
                >
                  {isCopied ? <><CheckCircle2 size={14} /> Copied!</> : <><Copy size={14} /> Copy Code</>}
                </button>
                <button onClick={() => setShowPatched(false)} className="px-4 py-2 bg-slate-800 hover:bg-red-900/40 hover:text-red-400 hover:border-red-900/50 text-slate-300 text-xs font-bold rounded-lg border border-slate-700 transition-all shadow-sm flex items-center gap-2">
                  <X size={14} /> Close
                </button>
              </div>
            </div>
            <div className="flex-grow p-6 overflow-auto bg-[#0a0f18] selection:bg-emerald-900">
               <pre className="text-sm font-mono text-emerald-400 whitespace-pre leading-relaxed block w-full">
                 {results.remediated_code}
               </pre>
            </div>
          </div>
        </div>
      )}

      {/* SPLIT PANE LAYOUT */}
      <div className="flex flex-col lg:flex-row h-screen w-full">
        
        {/* LEFT PANE */}
        <div className="lg:w-[45%] bg-white border-r border-slate-200 p-8 lg:p-14 flex flex-col relative z-10 shadow-sm">
          
          <div className="flex items-center gap-3 mb-16 relative z-10">
            <div className="w-12 h-12 bg-slate-50 border border-slate-200 text-slate-800 rounded-xl flex items-center justify-center shadow-sm">
              <Shield size={24} />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-slate-800">POV AI</h1>
              <p className="text-slate-500 text-[10px] font-semibold tracking-wider mt-1 uppercase">Enterprise Quality</p>
            </div>
          </div>

          <div className="flex-grow flex flex-col justify-center relative z-10">
            <h2 className="text-4xl lg:text-5xl font-extrabold tracking-tight leading-[1.15] text-slate-900 mb-6">
              Automated <br/><span className="text-blue-600">Security</span> Testing
            </h2>
            <p className="text-slate-600 text-base leading-relaxed max-w-md font-medium mb-10">
              A comprehensive toolkit for identifying configuration flaws, code vulnerabilities, and network issues through advanced AI modeling.
            </p>

            <div className="grid gap-4">
              <div className="p-5 rounded-2xl bg-slate-50 border border-slate-100 hover:border-slate-200 transition-colors">
                <div className="flex items-center gap-3 mb-2">
                  <div className="p-1.5 bg-blue-100 text-blue-600 rounded-lg"><Cpu size={16}/></div>
                  <h3 className="font-semibold text-slate-800 text-sm">Static Code Analysis (SAST)</h3>
                </div>
                <p className="text-sm text-slate-500 leading-relaxed ml-10">
                  Inspects source files directly. Detects SQL Injections, Code Executions, and Hardcoded Secrets using Taint Analysis.
                </p>
              </div>

              <div className="p-5 rounded-2xl bg-slate-50 border border-slate-100 hover:border-slate-200 transition-colors">
                <div className="flex items-center gap-3 mb-2">
                  <div className="p-1.5 bg-emerald-100 text-emerald-600 rounded-lg"><Target size={16}/></div>
                  <h3 className="font-semibold text-slate-800 text-sm">Dynamic Testing (DAST)</h3>
                </div>
                <p className="text-sm text-slate-500 leading-relaxed ml-10">
                  Evaluates live URLs using active polling. Confirms missing Header configurations and exposed sensitive files.
                </p>
              </div>
            </div>
          </div>
          
          <div className="mt-10 text-[10px] text-slate-400 font-semibold uppercase tracking-widest relative z-10">
             Version 3.0.0 — Enterprise Architecture
          </div>
        </div>

        {/* RIGHT PANE - DASHBOARD */}
        <div className="flex-[1] bg-slate-50 flex flex-col h-screen overflow-y-auto">
          
          {/* Top Bar */}
          <header className="sticky top-0 w-full bg-white/80 backdrop-blur-md border-b border-slate-200 px-6 py-4 z-30 flex items-center justify-between shadow-sm">
            <div className="flex bg-slate-100 p-1.5 rounded-lg">
              <button onClick={() => setActiveTab("code")} className={`flex items-center gap-2 px-4 py-1.5 text-xs font-semibold rounded-md transition-all ${activeTab === "code" ? "bg-white text-slate-800 shadow-sm" : "text-slate-500 hover:text-slate-700"}`}>
                <Code size={14} /> SAST
              </button>
              <button onClick={() => setActiveTab("url")} className={`flex items-center gap-2 px-4 py-1.5 text-xs font-semibold rounded-md transition-all ${activeTab === "url" ? "bg-white text-slate-800 shadow-sm" : "text-slate-500 hover:text-slate-700"}`}>
                <Globe size={14} /> DAST
              </button>
              <button onClick={() => setActiveTab("zip")} className={`flex items-center gap-2 px-4 py-1.5 text-xs font-semibold rounded-md transition-all ${activeTab === "zip" ? "bg-white text-slate-800 shadow-sm" : "text-slate-500 hover:text-slate-700"}`}>
                <UploadCloud size={14} /> Folder Scan
              </button>
              {isAdmin && (
                <button onClick={() => setActiveTab("admin")} className={`flex items-center gap-2 px-4 py-1.5 text-xs font-semibold rounded-md transition-all ${activeTab === "admin" ? "bg-red-50 text-red-600 shadow-sm" : "text-slate-500 hover:text-red-500"}`}>
                  <Server size={14} /> Logs
                </button>
              )}
            </div>

            <div className="flex items-center gap-4">
              {token ? (
                <div className="flex items-center gap-3 bg-white border border-slate-200 rounded-full pl-3 pr-1 py-1 shadow-sm">
                  <div className={`w-2 h-2 rounded-full ${isAdmin ? 'bg-red-500' : 'bg-blue-500'}`}></div>
                  <span className="text-xs font-bold text-slate-700 capitalize pr-2">{username}</span>
                  <button onClick={handleLogout} className="p-1.5 hover:bg-red-50 hover:text-red-600 text-slate-400 rounded-full transition-colors ml-1">
                    <LogOut size={14}/>
                  </button>
                </div>
              ) : (
                <div className="flex items-center gap-2 shrink-0">
                  <button onClick={() => setAuthModal("login")} className="px-4 py-2 text-xs font-semibold text-slate-600 hover:text-slate-900 transition-colors">Sign In</button>
                  <button onClick={() => setAuthModal("register")} className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white text-xs font-semibold rounded-lg shadow-sm transition-all">
                    Sign Up
                  </button>
                </div>
              )}

              {!isAdmin && (
                <button onClick={() => setAuthModal("admin_request")} className="p-1.5 text-slate-300 hover:text-red-500 transition-colors">
                  <KeyRound size={18} />
                </button>
              )}
            </div>
          </header>

          <main className="p-6 lg:p-10 flex-grow w-full max-w-5xl mx-auto flex flex-col gap-6 relative">
            
            {/* ADMIN LOGS */}
            {activeTab === "admin" && isAdmin && (
              <div className="bg-white border border-slate-200 rounded-2xl overflow-hidden flex flex-col h-[80vh] shadow-sm animate-in fade-in">
                <div className="px-6 py-4 border-b border-slate-100 flex justify-between items-center bg-slate-50/50">
                  <h3 className="font-semibold text-sm text-slate-800 flex items-center gap-2">
                    <History className="text-red-500" size={16}/> System Security Logs
                  </h3>
                  <button onClick={loadAdminLogs} className="text-xs font-semibold border border-slate-200 hover:bg-slate-100 text-slate-600 px-3 py-1.5 rounded-md transition-all shadow-sm">
                    Refresh
                  </button>
                </div>
                <div className="flex-grow overflow-auto p-0">
                  {isLoadingLogs ? (
                    <div className="p-20 text-center text-slate-400 flex flex-col items-center gap-3 text-sm">
                      <Loader2 size={24} className="animate-spin text-slate-300"/> Loading records...
                    </div>
                  ) : adminLogs.length === 0 ? (
                    <div className="p-20 text-center text-slate-400 text-sm">No recent activity logged in the system.</div>
                  ) : (
                    <table className="w-full text-left text-xs whitespace-nowrap">
                      <thead className="bg-slate-50 sticky top-0 border-b border-slate-100 z-10 text-slate-500 uppercase font-semibold">
                        <tr>
                          <th className="py-3 px-6">Timestamp</th>
                          <th className="py-3 px-6">User</th>
                          <th className="py-3 px-6">Status</th>
                          <th className="py-3 px-6">IP Address</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {adminLogs.map((log, i) => (
                          <tr key={i} className="hover:bg-slate-50/50 transition-colors text-slate-700">
                            <td className="py-3 px-6">{new Date(log.timestamp).toLocaleString()}</td>
                            <td className="py-3 px-6 font-semibold">{log.user}</td>
                            <td className="py-3 px-6">
                              <span className={`px-2 py-1 rounded text-[10px] uppercase font-bold border ${
                                log.status.includes('success') ? 'bg-emerald-50 text-emerald-600 border-emerald-100' : 
                                log.status.includes('code_req') ? 'bg-blue-50 text-blue-600 border-blue-100' :
                                'bg-red-50 text-red-600 border-red-100'
                              }`}>
                                {log.status.replace(/_/g, " ")}
                              </span>
                            </td>
                            <td className="py-3 px-6 text-slate-400 font-mono">{log.ip}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            )}

            {/* SCANNER PAYLOAD INPUT */}
            {activeTab !== "admin" && (
              <>
                <div className="bg-white border border-slate-200 rounded-xl p-2 flex flex-col gap-2 relative shadow-sm">
                  {!token && (
                    <div className="absolute top-4 right-4 z-10">
                      <span className="bg-amber-50 text-amber-700 text-[10px] uppercase font-bold px-2 py-1 rounded border border-amber-200 flex items-center gap-1 shadow-sm">
                        <Lock size={10}/> Read Only Mode
                      </span>
                    </div>
                  )}

                  {activeTab === "zip" ? (
                    <div className="relative p-8 h-80 bg-slate-50/50 rounded-lg flex flex-col items-center justify-center border-2 border-dashed border-slate-300 hover:border-blue-400 transition-all group overflow-hidden">
                      <div className="flex flex-col items-center justify-center gap-4 text-center">
                        <div className="flex gap-4">
                           <div className="p-4 bg-white rounded-xl shadow-sm border border-slate-200 relative group/btn overflow-hidden transition-all hover:scale-105 cursor-pointer">
                             <input 
                               type="file" 
                               {...({ webkitdirectory: "true", directory: "true", mozdirectory: "true" } as any)} 
                               onChange={handleFolderUpload} 
                               className="absolute inset-0 opacity-0 cursor-pointer z-20" 
                             />
                             <UploadCloud size={24} className="text-emerald-500 mb-2 mx-auto" />
                             <span className="text-xs font-bold text-slate-700">Upload Folder</span>
                           </div>
                        </div>
                        <div className="max-w-xs">
                          <p className="text-sm font-semibold text-slate-800">{zipFile ? "Source Ready for Analysis" : "Analyze Project Workspace"}</p>
                          <p className="text-[10px] text-slate-500 mt-1 uppercase tracking-widest leading-relaxed">
                            {zipFile ? (zipFile instanceof Blob ? "Bundled Project Folder" : (zipFile as File).name) : "Select a compressed file or a direct project folder to perform recursive SAST."}
                          </p>
                        </div>
                        {zipFile && (
                          <div className="mt-2 text-[10px] bg-emerald-100 text-emerald-700 font-bold px-3 py-1 rounded-full animate-pulse">
                            READY TO SCAN ({payloadSize > 1024 * 1024 ? `${(payloadSize / 1024 / 1024).toFixed(2)} MB` : `${(payloadSize / 1024).toFixed(1)} KB`})
                          </div>
                        )}
                        {!zipFile && !isScanning && (
                           <div className="mt-2 text-[9px] text-slate-400 font-medium">
                              Recursive scanner will auto-blacklist node_modules & binary assets.
                           </div>
                        )}
                      </div>
                    </div>
                  ) : activeTab === "code" ? (
                    <textarea
                      disabled={isScanning}
                      placeholder="Paste target source code here..."
                      value={codeInput} onChange={e => setCodeInput(e.target.value)}
                      className="w-full h-80 p-5 font-mono text-sm bg-slate-50/50 text-slate-800 rounded-lg outline-none focus:ring-2 focus:ring-blue-500/20 border border-transparent focus:border-blue-300 transition-all resize-y placeholder:text-slate-400"
                    />
                  ) : (
                    <div className="relative p-2 bg-slate-50/50 rounded-lg border border-transparent focus-within:border-blue-300 focus-within:ring-2 focus-within:ring-blue-500/20 transition-all">
                       <Globe size={18} className="absolute left-5 top-[22px] text-slate-400" />
                       <input 
                         disabled={isScanning}
                         placeholder="https://example.com"
                         value={urlInput} onChange={e => setUrlInput(e.target.value)}
                         className="w-full py-4 pl-12 pr-4 bg-transparent text-slate-800 text-sm outline-none placeholder:text-slate-400 font-medium"
                       />
                    </div>
                  )}
                  
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-100 flex items-center justify-between">
                    <span className="text-[11px] font-semibold flex items-center gap-2 pl-2">
                       <Zap size={14} className={token ? "text-emerald-500" : "text-slate-400"}/> 
                       {token ? <span className="text-slate-700">Scanner active. Awaiting payload.</span> : <span className="text-slate-500">Authentication required to execute actions.</span>}
                    </span>
                    <button
                      disabled={isScanning || (activeTab==='code' && !codeInput.trim()) || (activeTab==='url' && !urlInput.trim()) || (activeTab==='zip' && !zipFile)}
                      onClick={executeScan}
                      className={`flex items-center gap-2 px-6 py-2.5 text-xs font-semibold rounded-lg transition-all shadow-sm relative overflow-hidden ${
                        !token ? "bg-blue-600 hover:bg-blue-700 text-white shadow-blue-600/20" : 
                        "bg-slate-800 hover:bg-slate-700 text-white disabled:opacity-50 disabled:cursor-not-allowed"
                      }`}
                    >
                      {activeTab === 'code' && isScanning && (
                         <div className="absolute inset-0 bg-blue-500/20 w-full animate-pulse z-0"></div>
                      )}
                      
                      {isScanning ? (
                        <span className="flex items-center gap-2 relative z-10"><Loader2 size={16} className="animate-spin"/> Scanning...</span>
                      ) : !token ? (
                        <span className="flex items-center gap-2 relative z-10"><Lock size={16}/> Authenticate</span>
                      ) : (
                        <span className="flex items-center gap-2 relative z-10"><Shield size={16}/> Initiate Scan</span>
                      )}
                    </button>
                  </div>

                  {/* PROGRESS BAR */}
                  {(isScanning || scanProgress > 0) && (
                     <div className="absolute -bottom-[2px] left-0 w-full h-[3px] bg-slate-100 rounded-b-xl overflow-hidden">
                       <div 
                         style={{ width: `${scanProgress}%` }} 
                         className="h-full bg-blue-500 transition-all duration-200 ease-out shadow-[0_0_10px_rgba(59,130,246,0.8)] relative"
                       >
                         {isScanning && scanProgress > 5 && (
                           <div className="absolute -top-6 right-0 text-[9px] font-bold text-blue-600 bg-white px-1.5 py-0.5 rounded border border-blue-100 shadow-sm whitespace-nowrap">
                             Scanning: {scanProgress}%
                           </div>
                         )}
                       </div>
                     </div>
                  )}
                </div>

                {error && (
                  <div className="bg-red-50 text-red-600 border border-red-200 rounded-xl p-4 flex items-center gap-3 text-sm font-medium animate-in fade-in transition-all">
                    <AlertTriangle size={18} className="shrink-0"/> {error}
                  </div>
                )}

                {/* RESULTS */}
                {results && (
                  <div className="flex flex-col gap-6 animate-in slide-in-from-bottom-4 duration-500 ease-out pb-20 mt-4">
                    <div className="flex items-center gap-4 py-2">
                      <div className="h-[1px] bg-slate-200 flex-grow"></div>
                      <span className="text-[11px] font-bold text-slate-400 uppercase tracking-widest bg-slate-50 px-2">Analysis Results</span>
                      <div className="h-[1px] bg-slate-200 flex-grow"></div>
                    </div>

                    <div className="bg-white border border-slate-200 rounded-2xl shadow-sm p-8 relative overflow-hidden">
                       <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-5 mb-6">
                         <div>
                           <h2 className="text-xl font-bold text-slate-800">Scan Complete</h2>
                           <p className="text-xs text-slate-500 mt-1">Processed in <span className="font-semibold text-slate-700">{results.scan_time_ms}ms</span></p>
                         </div>
                         <div className="flex items-center gap-3">
                           <button onClick={exportPDF} className="px-4 py-2 bg-blue-50 hover:bg-blue-100 text-blue-600 text-xs font-bold rounded-lg border border-blue-200 transition-colors shadow-sm flex items-center gap-2">
                             <FileText size={14}/> Export PDF
                           </button>
                           {results.remediated_code && results.issues_found > 0 && (
                             <button onClick={() => setShowPatched(true)} className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white text-xs font-bold rounded-lg border border-slate-700 transition-colors shadow-sm flex items-center gap-2">
                               <Shield size={14} className="text-emerald-400"/> View Secure Code
                             </button>
                           )}
                           <div className={`px-4 py-2 flex items-center gap-2 rounded-lg border text-xs font-bold ${results.issues_found > 0 ? 'bg-red-50 text-red-600 border-red-200' : 'bg-emerald-50 text-emerald-600 border-emerald-200'}`}>
                             {results.issues_found > 0 ? <><AlertTriangle size={14}/> {results.issues_found} Issues Found</> : <><CheckCircle2 size={14}/> Secure Infrastructure</>}
                           </div>
                         </div>
                       </div>

                       {results.issues_found === 0 ? (
                         <div className="py-12 flex flex-col items-center justify-center text-center">
                           <div className="bg-emerald-100 text-emerald-500 p-4 rounded-full mb-4 ring-8 ring-emerald-50 shadow-sm"><CheckCircle2 size={32}/></div>
                           <h3 className="text-lg font-bold text-slate-800">No Vulnerabilities Detected</h3>
                           <p className="text-slate-500 text-sm max-w-sm mt-2 leading-relaxed">The AI analyzer did not find any immediate security flaws or configuration issues in the provided context.</p>
                         </div>
                       ) : (
                         <div className="grid gap-5">
                           {(results.vulnerabilities || []).map((v: any, i: number) => (
                              <div key={i} className="border border-slate-200 rounded-xl overflow-hidden bg-white hover:border-slate-300 transition-colors shadow-sm">
                                <div className="bg-slate-50 px-5 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                                  <div className="flex items-center gap-3">
                                    <div className={`text-[10px] font-bold uppercase tracking-widest px-2 py-1 rounded border flex items-center gap-3 ${renderSeverity(v.severity)}`}>
                                      <span>CVSS: {v.cvss}</span>|<span>{v.severity}</span>
                                      <span className="opacity-50">|</span>
                                      <span className="flex items-center gap-1">
                                        Conf: {(v.ai_confidence * 100).toFixed(1)}%
                                        {v.type.match(/CWE-\d+/i) && (
                                          <span className="ml-1 bg-white/20 px-1.5 py-0.5 rounded border border-white/30 backdrop-blur-sm">
                                            {formatCWE(v.type)}
                                          </span>
                                        )}
                                      </span>
                                    </div>
                                    <div className="flex flex-col gap-1">
                                      <h4 className="font-bold text-slate-800 text-sm flex items-center flex-wrap gap-2">
                                        {v.type.replace(/CWE-\d+:/i, '').trim()}
                                      </h4>
                                      {v.file_path && (
                                        <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400 bg-slate-50/80 px-2 py-0.5 rounded border border-slate-100 self-start">
                                          <FileText size={10}/> {v.file_path}
                                        </div>
                                      )}
                                    </div>
                                  </div>
                                  <div className="flex gap-2">
                                    {v.mitre && <span className="text-[10px] font-medium text-slate-500 bg-white px-2 py-1 rounded border border-slate-200 shadow-sm">{v.mitre}</span>}
                                    {v.line && <span className="text-[10px] font-medium text-slate-500 bg-white px-2 py-1 rounded border border-slate-200 shadow-sm">Line {v.line}</span>}
                                  </div>
                                </div>
                                <div className="p-5 flex flex-col gap-5">
                                  <p className="text-sm text-slate-600 leading-relaxed">{v.description}</p>
                                  
                                  {v.code_snippet && (
                                    <div className="bg-red-50/50 border border-red-100 rounded-lg p-3">
                                      <p className="text-[10px] font-bold uppercase text-red-500/80 mb-2 tracking-widest flex items-center gap-1.5"><Code size={12}/> Problem Snippet</p>
                                      <code className="text-xs font-mono text-red-700 block overflow-x-auto whitespace-pre">{v.code_snippet}</code>
                                    </div>
                                  )}
                                  
                                  <div className="bg-slate-800 rounded-xl p-5 border border-slate-900 mt-2 shadow-inner relative text-white">
                                    <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-700">
                                      <div className="flex items-center gap-2">
                                        <Shield className="text-blue-400" size={16}/>
                                        <h5 className="text-[11px] font-bold uppercase tracking-widest">AI Fix Recommendation</h5>
                                      </div>
                                      <span className="text-[10px] font-medium text-slate-400">Confidence: {(v.ai_confidence * 100).toFixed(1)}%</span>
                                    </div>
                                    <p className="text-sm text-slate-200 mb-4 leading-relaxed">{v.remediation}</p>
                                    {v.remediation_code && (
                                      <pre className="text-xs font-mono text-emerald-400 bg-slate-950 p-4 rounded-lg overflow-x-auto border border-slate-800/50">
                                        {v.remediation_code}
                                      </pre>
                                    )}
                                  </div>
                                </div>
                              </div>
                           ))}
                         </div>
                       )}
                    </div>
                  </div>
                )}
              </>
            )}
          </main>
        </div>
      </div>
      {/* FALLBACK OVERLAY FOR MISSING PACKAGES */}
      {!isJszipReady && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-900/90 backdrop-blur-md p-4 transition-all">
          <div className="bg-white rounded-2xl shadow-xl w-full max-w-sm overflow-hidden relative border border-slate-100 p-8 text-center">
            <Loader2 size={40} className="animate-spin text-blue-500 mx-auto mb-4" />
            <h2 className="text-xl font-bold text-slate-800 mb-2">Installing Packages</h2>
            <p className="text-sm text-slate-500 mb-6 leading-relaxed">
              JSZip library is not loaded yet. Please restart the application using <strong>'run.bat'</strong>. 
              The system will automatically install dependencies.
            </p>
            <button onClick={() => setIsJszipReady(true)} className="w-full bg-slate-800 hover:bg-slate-700 text-white font-semibold py-2 rounded-lg transition-colors text-xs">
              Go Back
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
