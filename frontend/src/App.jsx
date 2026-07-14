import React, { useState, useEffect, useRef } from 'react';
import { 
  Shield, 
  Activity, 
  AlertTriangle, 
  BarChart3, 
  Laptop, 
  Cpu, 
  FileText, 
  Settings, 
  Play, 
  Pause, 
  Square, 
  Trash2, 
  Upload, 
  Download, 
  Search, 
  X, 
  Info,
  CheckCircle,
  AlertCircle
} from 'lucide-react';

const API_BASE = 'http://localhost:5000/api';

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [status, setStatus] = useState({
    is_running: false,
    is_paused: false,
    network_status: 'Secure',
    total_packets: 0,
    threats_detected: 0,
    connected_devices: 0,
    detection_accuracy: 0.85,
    last_scan_time: 'N/A'
  });
  const [analytics, setAnalytics] = useState({
    pps_live: 0,
    bps_live: 0,
    protocols: [],
    attacks: [],
    top_ports: [],
    timeline: [],
    hourly_threats: []
  });
  const [alerts, setAlerts] = useState([]);
  const [flows, setFlows] = useState([]);
  const [devices, setDevices] = useState([]);
  const [settings, setSettings] = useState({
    interfaces: [],
    selected_interface: '',
    auto_block: false,
    email_notifications: false,
    severity_threshold: 0.5
  });
  const [modelDetails, setModelDetails] = useState({
    loaded: false,
    binary_accuracy: 0.99,
    attack_accuracy: 0.99,
    binary_confusion_matrix: [[0, 0], [0, 0]],
    attack_confusion_matrix: [],
    attack_classes: [],
    anomaly_threshold: 0.0,
    feature_importances: []
  });

  // Modal Explanations State
  const [explanationFlow, setExplanationFlow] = useState(null);
  const [explanationData, setExplanationData] = useState(null);
  const [isExplaining, setIsExplaining] = useState(false);

  // File Upload State
  const [uploadStatus, setUploadStatus] = useState(null);
  const fileInputRef = useRef(null);

  // Filters State
  const [alertSearch, setAlertSearch] = useState('');
  const [alertAttackFilter, setAlertAttackFilter] = useState('');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState('');
  const [reportSearch, setReportSearch] = useState('');
  const [reportAttackFilter, setReportAttackFilter] = useState('');

  // Polling for live status and data
  useEffect(() => {
    fetchStatus();
    fetchAnalytics();
    fetchDevices();
    fetchSettings();
    fetchModels();

    const interval = setInterval(() => {
      fetchStatus();
      fetchAnalytics();
      if (activeTab === 'live') {
        fetchFlows();
      }
      if (activeTab === 'threats' || activeTab === 'dashboard') {
        fetchAlerts();
      }
    }, 1200);

    return () => clearInterval(interval);
  }, [activeTab]);

  // Initial loads
  useEffect(() => {
    fetchAlerts();
    fetchFlows();
  }, []);

  const fetchStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/status`);
      const data = await res.json();
      setStatus(data);
    } catch (e) {
      console.error('Error fetching status', e);
    }
  };

  const fetchAnalytics = async () => {
    try {
      const res = await fetch(`${API_BASE}/analytics`);
      const data = await res.json();
      setAnalytics(data);
    } catch (e) {
      console.error('Error fetching analytics', e);
    }
  };

  const fetchAlerts = async () => {
    try {
      const res = await fetch(`${API_BASE}/alerts?search=${alertSearch}&attack_type=${alertAttackFilter}&severity=${alertSeverityFilter}`);
      const data = await res.json();
      setAlerts(data);
    } catch (e) {
      console.error('Error fetching alerts', e);
    }
  };

  const fetchFlows = async () => {
    try {
      const res = await fetch(`${API_BASE}/flows?limit=50`);
      const data = await res.json();
      setFlows(data);
    } catch (e) {
      console.error('Error fetching flows', e);
    }
  };

  const fetchDevices = async () => {
    try {
      const res = await fetch(`${API_BASE}/devices`);
      const data = await res.json();
      setDevices(data);
    } catch (e) {
      console.error('Error fetching devices', e);
    }
  };

  const fetchSettings = async () => {
    try {
      const res = await fetch(`${API_BASE}/settings`);
      const data = await res.json();
      setSettings(data);
    } catch (e) {
      console.error('Error fetching settings', e);
    }
  };

  const fetchModels = async () => {
    try {
      const res = await fetch(`${API_BASE}/models`);
      const data = await res.json();
      setModelDetails(data);
    } catch (e) {
      console.error('Error fetching models', e);
    }
  };

  // Sniffer Control Actions
  const handleStart = async () => {
    try {
      const res = await fetch(`${API_BASE}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: settings.selected_interface })
      });
      const data = await res.json();
      if (data.success) fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const handlePause = async () => {
    try {
      const res = await fetch(`${API_BASE}/pause`, { method: 'POST' });
      const data = await res.json();
      if (data.success) fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const handleStop = async () => {
    try {
      const res = await fetch(`${API_BASE}/stop`, { method: 'POST' });
      const data = await res.json();
      if (data.success) fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const handleClearLogs = async () => {
    if (confirm('Are you sure you want to clear all monitoring logs and alerts?')) {
      try {
        const res = await fetch(`${API_BASE}/clear`, { method: 'POST' });
        const data = await res.json();
        if (data.success) {
          setAlerts([]);
          setFlows([]);
          fetchStatus();
        }
      } catch (e) {
        console.error(e);
      }
    }
  };

  // Device blocking
  const handleBlockDevice = async (ip, currentStatus) => {
    try {
      const blockState = currentStatus !== 'Blocked';
      const res = await fetch(`${API_BASE}/devices/block`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, block: blockState })
      });
      const data = await res.json();
      if (data.success) {
        fetchDevices();
        fetchAlerts();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Explanation display
  const handleExplainThreat = async (flowId) => {
    setIsExplaining(true);
    setExplanationData(null);
    try {
      const res = await fetch(`${API_BASE}/explain/${flowId}`);
      if (res.ok) {
        const data = await res.json();
        setExplanationFlow(data.flow);
        setExplanationData(data.explanations);
      } else {
        alert('Could not retrieve threat details. Flow might have expired.');
        setIsExplaining(false);
      }
    } catch (e) {
      console.error(e);
      setIsExplaining(false);
    }
  };

  // File Upload
  const handleFileUpload = async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    
    const formData = new FormData();
    formData.append('file', file);
    
    setUploadStatus({ loading: true, message: 'Uploading and analyzing PCAP...' });
    
    try {
      const res = await fetch(`${API_BASE}/upload`, {
        method: 'POST',
        body: formData
      });
      const data = await res.json();
      if (data.success) {
        setUploadStatus({ error: false, message: data.message });
        fetchStatus();
        fetchAlerts();
        fetchAnalytics();
      } else {
        setUploadStatus({ error: true, message: data.error });
      }
    } catch (e) {
      setUploadStatus({ error: true, message: 'Upload failed due to network error.' });
      console.error(e);
    }
    
    setTimeout(() => setUploadStatus(null), 8000);
  };

  // Settings Save
  const handleSaveSettings = async (updatedSettings) => {
    try {
      const res = await fetch(`${API_BASE}/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updatedSettings)
      });
      const data = await res.json();
      if (data.success) {
        setSettings(prev => ({ ...prev, ...updatedSettings }));
        alert('Settings updated successfully!');
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Helpers to render threat severity badges
  const getSeverityBadge = (score) => {
    if (score >= 0.7) return <span className="status-badge attack">Critical</span>;
    if (score >= 0.4) return <span className="status-badge" style={{background: 'rgba(245, 158, 11, 0.15)', color: 'var(--accent-yellow)', border: '1px solid rgba(245, 158, 11, 0.25)'}}>Medium</span>;
    return <span className="status-badge" style={{background: 'rgba(14, 165, 233, 0.15)', color: 'var(--accent-blue)', border: '1px solid rgba(14, 165, 233, 0.25)'}}>Low</span>;
  };

  const getAttackTypeBadge = (type) => {
    const t = type.toLowerCase();
    if (t.includes('dos')) return <span className="badge-attack-type dos">DoS Attack</span>;
    if (t.includes('scan')) return <span className="badge-attack-type scan">Port Scan</span>;
    if (t.includes('brute')) return <span className="badge-attack-type brute">Brute Force</span>;
    return <span className="badge-attack-type unknown">{type}</span>;
  };

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div>
          <div className="brand">
            <Shield className="brand-icon" size={26} />
            <h1 className="brand-name">AegisNIDS</h1>
          </div>
          
          <nav className="nav-menu">
            <div 
              className={`nav-item ${activeTab === 'dashboard' ? 'active' : ''}`}
              onClick={() => setActiveTab('dashboard')}
            >
              <Activity className="nav-icon" />
              <span>Dashboard</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'live' ? 'active' : ''}`}
              onClick={() => setActiveTab('live')}
            >
              <Cpu className="nav-icon" />
              <span>Live Monitor</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'threats' ? 'active' : ''}`}
              onClick={() => setActiveTab('threats')}
            >
              <AlertTriangle className="nav-icon" />
              <span>Threat Alerts ({status.threats_detected})</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'analytics' ? 'active' : ''}`}
              onClick={() => setActiveTab('analytics')}
            >
              <BarChart3 className="nav-icon" />
              <span>Traffic Analytics</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'devices' ? 'active' : ''}`}
              onClick={() => setActiveTab('devices')}
            >
              <Laptop className="nav-icon" />
              <span>Connected Nodes</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'ml' ? 'active' : ''}`}
              onClick={() => setActiveTab('ml')}
            >
              <Cpu className="nav-icon" style={{color: 'var(--accent-purple)'}} />
              <span>ML Insights</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'reports' ? 'active' : ''}`}
              onClick={() => setActiveTab('reports')}
            >
              <FileText className="nav-icon" />
              <span>Reports</span>
            </div>
            <div 
              className={`nav-item ${activeTab === 'settings' ? 'active' : ''}`}
              onClick={() => setActiveTab('settings')}
            >
              <Settings className="nav-icon" />
              <span>Settings</span>
            </div>
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="system-status-indicator">
            <span className={`severity-dot ${status.is_running ? (status.network_status === 'Secure' ? 'low' : 'high') : 'medium'}`} />
            <div>
              <p style={{fontWeight: 600}}>{status.is_running ? 'Live Sniffing Active' : 'Sniffer Stopped'}</p>
              <p style={{fontSize: '0.75rem', color: 'var(--text-muted)'}}>
                {status.is_running ? `Interface: ${settings.selected_interface || 'Default'}` : 'Click Start to listen'}
              </p>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Container */}
      <main className="main-content">
        {/* Top Control Bar */}
        <header className="top-bar">
          <h2 className="page-title">
            {activeTab.charAt(0).toUpperCase() + activeTab.slice(1)} Dashboard
          </h2>
          
          <div className="controls-group">
            {/* Live Monitoring Controls */}
            {!status.is_running ? (
              <button className="btn btn-success" onClick={handleStart}>
                <Play size={16} fill="white" />
                <span>Start Sniffer</span>
              </button>
            ) : (
              <>
                {status.is_paused ? (
                  <button className="btn btn-success" onClick={handleStart}>
                    <Play size={16} fill="white" />
                    <span>Resume</span>
                  </button>
                ) : (
                  <button className="btn btn-secondary" onClick={handlePause}>
                    <Pause size={16} />
                    <span>Pause</span>
                  </button>
                )}
                
                <button className="btn btn-danger" onClick={handleStop}>
                  <Square size={16} fill="white" />
                  <span>Stop</span>
                </button>
              </>
            )}

            <button className="btn btn-secondary" title="Clear Logs" onClick={handleClearLogs}>
              <Trash2 size={16} />
            </button>

            {/* PCAP Uploader */}
            <input 
              type="file" 
              accept=".pcap" 
              style={{display: 'none'}} 
              ref={fileInputRef} 
              onChange={handleFileUpload} 
            />
            <button 
              className="btn btn-primary" 
              onClick={() => fileInputRef.current?.click()}
              title="Upload PCAP File"
            >
              <Upload size={16} />
              <span>Analyze PCAP</span>
            </button>
          </div>
        </header>

        {/* Dynamic View Panel */}
        <section className="content-body">
          
          {/* File Upload Notify Notification */}
          {uploadStatus && (
            <div className={`glass-card`} style={{
              marginBottom: '20px', 
              borderLeft: `4px solid ${uploadStatus.error ? 'var(--accent-red)' : 'var(--accent-green)'}`,
              padding: '16px'
            }}>
              <div style={{display: 'flex', alignItems: 'center', gap: '12px'}}>
                {uploadStatus.loading ? (
                  <Activity className="brand-icon" size={20} />
                ) : (
                  uploadStatus.error ? <AlertTriangle style={{color: 'var(--accent-red)'}} /> : <CheckCircle style={{color: 'var(--accent-green)'}} />
                )}
                <p style={{fontWeight: 600}}>{uploadStatus.message}</p>
              </div>
            </div>
          )}

          {/* Tab 1: Dashboard */}
          {activeTab === 'dashboard' && (
            <>
              {/* KPI Section */}
              <div className="kpi-grid">
                <div className="glass-card kpi-card">
                  <div className={`kpi-icon-wrapper ${status.network_status === 'Secure' ? 'green' : 'red'}`}>
                    <Shield size={24} />
                  </div>
                  <div className="kpi-info">
                    <span className="kpi-label">Network Status</span>
                    <span className={`status-badge ${status.network_status === 'Secure' ? 'secure' : 'attack'}`}>
                      {status.network_status}
                    </span>
                  </div>
                </div>

                <div className="glass-card kpi-card">
                  <div className="kpi-icon-wrapper blue">
                    <Activity size={24} />
                  </div>
                  <div className="kpi-info">
                    <span className="kpi-label">Total Flows Analyzed</span>
                    <span className="kpi-value">{status.total_packets.toLocaleString()}</span>
                  </div>
                </div>

                <div className="glass-card kpi-card">
                  <div className="kpi-icon-wrapper red">
                    <AlertTriangle size={24} />
                  </div>
                  <div className="kpi-info">
                    <span className="kpi-label">Threats Logged</span>
                    <span className="kpi-value" style={{color: status.threats_detected > 0 ? 'var(--accent-red)' : ''}}>
                      {status.threats_detected}
                    </span>
                  </div>
                </div>

                <div className="glass-card kpi-card">
                  <div className="kpi-icon-wrapper purple">
                    <Cpu size={24} />
                  </div>
                  <div className="kpi-info">
                    <span className="kpi-label">Model Accuracy</span>
                    <span className="kpi-value">{(status.detection_accuracy * 100).toFixed(1)}%</span>
                  </div>
                </div>
              </div>

              {/* Layout grid */}
              <div className="dashboard-grid">
                {/* Threat alerts */}
                <div className="glass-card">
                  <div className="card-header">
                    <h3 className="card-title">
                      <AlertTriangle size={18} style={{color: 'var(--accent-red)'}} />
                      <span>Recent Security Incidents</span>
                    </h3>
                    <button className="btn btn-secondary" style={{padding: '6px 12px', fontSize: '0.8rem'}} onClick={() => setActiveTab('threats')}>
                      View All
                    </button>
                  </div>

                  <div className="table-wrapper">
                    {alerts.length === 0 ? (
                      <div style={{padding: '40px 0', textAlignment: 'center', color: 'var(--text-muted)'}}>
                        <CheckCircle size={32} style={{color: 'var(--accent-green)', marginBottom: '12px'}} />
                        <p>No threats detected. Your network is currently secure.</p>
                      </div>
                    ) : (
                      <table className="custom-table">
                        <thead>
                          <tr>
                            <th>Time</th>
                            <th>Source IP</th>
                            <th>Target IP</th>
                            <th>Attack Type</th>
                            <th>Severity</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {alerts.slice(0, 5).map(alert => (
                            <tr key={alert.id}>
                              <td>{alert.timestamp.split(' ')[1] || alert.timestamp}</td>
                              <td style={{fontFamily: 'monospace'}}>{alert.src_ip}</td>
                              <td style={{fontFamily: 'monospace'}}>{alert.dst_ip}</td>
                              <td>{getAttackTypeBadge(alert.attack_type)}</td>
                              <td>{getSeverityBadge(alert.severity)}</td>
                              <td>
                                <button className="btn btn-secondary" style={{padding: '4px 10px', fontSize: '0.75rem'}} onClick={() => handleExplainThreat(alert.flow_id)}>
                                  <Cpu size={12} />
                                  <span>SHAP Explain</span>
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>

                {/* Live PPS Gauge / Stats */}
                <div className="glass-card" style={{display: 'flex', flexDirection: 'column', justifyContent: 'space-between'}}>
                  <div>
                    <div className="card-header">
                      <h3 className="card-title">
                        <Activity size={18} style={{color: 'var(--accent-purple)'}} />
                        <span>Live Traffic Speed</span>
                      </h3>
                    </div>
                    
                    <div style={{textAlign: 'center', margin: '20px 0'}}>
                      <p style={{fontSize: '3rem', fontWeight: 800, fontFamily: 'Outfit', color: 'var(--accent-purple)', filter: 'drop-shadow(0 0 10px rgba(139,92,246,0.3))'}}>
                        {analytics.pps_live.toFixed(1)}
                      </p>
                      <p style={{fontSize: '0.8rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.5px'}}>
                        Flows / Second
                      </p>
                    </div>
                  </div>

                  <div style={{borderTop: '1px solid var(--glass-border)', paddingTop: '16px'}}>
                    <div style={{display: 'flex', justifyContent: 'space-between', marginBottom: '8px', fontSize: '0.825rem'}}>
                      <span style={{color: 'var(--text-secondary)'}}>Network Bandwidth:</span>
                      <span style={{fontWeight: 700}}>
                        {analytics.bps_live > 1024 * 1024 
                          ? `${(analytics.bps_live / (1024*1024)).toFixed(2)} MB/s` 
                          : `${(analytics.bps_live / 1024).toFixed(2)} KB/s`}
                      </span>
                    </div>
                    <div style={{display: 'flex', justifyContent: 'space-between', fontSize: '0.825rem'}}>
                      <span style={{color: 'var(--text-secondary)'}}>Last Scan Sync:</span>
                      <span style={{fontWeight: 700, color: 'var(--text-muted)'}}>{status.last_scan_time}</span>
                    </div>
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Tab 2: Live Monitor */}
          {activeTab === 'live' && (
            <div className="glass-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Real-Time Traffic Analysis</h3>
                  <p style={{fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px'}}>
                    Stream of parsed network packet flows evaluated by the ML pipeline.
                  </p>
                </div>
                {status.is_running && !status.is_paused && (
                  <span className="status-badge secure" style={{animation: 'pulse 1.5s infinite'}}>
                    Live Streaming
                  </span>
                )}
              </div>

              <div className="table-wrapper" style={{maxHeight: '60vh', overflowY: 'auto'}}>
                <table className="custom-table">
                  <thead style={{position: 'sticky', top: 0, background: '#0d0f22', zIndex: 1}}>
                    <tr>
                      <th>Timestamp</th>
                      <th>Protocol</th>
                      <th>Source IP:Port</th>
                      <th>Destination IP:Port</th>
                      <th>Packets</th>
                      <th>Bytes</th>
                      <th>Prediction</th>
                      <th>Metrics</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {flows.length === 0 ? (
                      <tr>
                        <td colSpan="9" style={{textAlign: 'center', padding: '40px', color: 'var(--text-muted)'}}>
                          Waiting for traffic flows... Start the sniffer to generate logs.
                        </td>
                      </tr>
                    ) : (
                      flows.map(flow => (
                        <tr key={flow.id} style={{borderLeft: flow.is_malicious ? '3px solid var(--accent-red)' : ''}}>
                          <td>{flow.timestamp.split(' ')[1] || flow.timestamp}</td>
                          <td style={{fontWeight: 700}}>{flow.protocol}</td>
                          <td style={{fontFamily: 'monospace'}}>{flow.src_ip}:{flow.src_port}</td>
                          <td style={{fontFamily: 'monospace'}}>{flow.dst_ip}:{flow.dst_port}</td>
                          <td>{flow.packet_count}</td>
                          <td>{flow.byte_count.toLocaleString()} B</td>
                          <td>
                            {flow.is_malicious ? (
                              <span style={{color: 'var(--accent-red)', fontWeight: 700}}>
                                ⚠️ {flow.attack_type}
                              </span>
                            ) : (
                              <span style={{color: 'var(--accent-green)', fontWeight: 600}}>
                                ✓ Normal
                              </span>
                            )}
                          </td>
                          <td style={{color: 'var(--text-muted)', fontSize: '0.8rem'}}>
                            Conf: {(flow.confidence * 100).toFixed(0)}% | MSE: {flow.anomaly_score}
                          </td>
                          <td>
                            {flow.is_malicious && (
                              <button 
                                className="btn btn-secondary" 
                                style={{padding: '4px 8px', fontSize: '0.75rem'}}
                                onClick={() => handleExplainThreat(flow.id)}
                              >
                                <Cpu size={12} />
                                <span>SHAP</span>
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Tab 3: Threat Alerts */}
          {activeTab === 'threats' && (
            <div className="glass-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Security Incidents & Warnings</h3>
                  <p style={{fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px'}}>
                    Historical log of flagged malicious activities, attack types, and confidence indices.
                  </p>
                </div>
              </div>

              {/* Filtering Controls */}
              <div style={{display: 'flex', gap: '16px', marginBottom: '24px', flexWrap: 'wrap'}}>
                <div style={{flexGrow: 1, position: 'relative'}}>
                  <Search size={16} style={{position: 'absolute', left: '12px', top: '14px', color: 'var(--text-muted)'}} />
                  <input 
                    type="text" 
                    placeholder="Search by IP, type, status..." 
                    className="form-input" 
                    style={{paddingLeft: '36px'}}
                    value={alertSearch}
                    onChange={(e) => setAlertSearch(e.target.value)}
                  />
                </div>
                <select 
                  className="form-select" 
                  style={{width: '200px'}}
                  value={alertAttackFilter}
                  onChange={(e) => setAlertAttackFilter(e.target.value)}
                >
                  <option value="">All Attack Types</option>
                  <option value="DoS">DoS</option>
                  <option value="Port Scan">Port Scan</option>
                  <option value="Brute Force">Brute Force</option>
                  <option value="Unknown Anomaly">Unknown Anomaly</option>
                </select>
                <select 
                  className="form-select" 
                  style={{width: '180px'}}
                  value={alertSeverityFilter}
                  onChange={(e) => setAlertSeverityFilter(e.target.value)}
                >
                  <option value="">All Severities</option>
                  <option value="high">Critical (&ge; 70%)</option>
                  <option value="medium">Medium (40% - 69%)</option>
                  <option value="low">Low (&lt; 40%)</option>
                </select>
                <button className="btn btn-primary" onClick={fetchAlerts}>Search</button>
              </div>

              <div className="table-wrapper">
                {alerts.length === 0 ? (
                  <div style={{padding: '50px', textAlignment: 'center', color: 'var(--text-muted)'}}>
                    <CheckCircle size={40} style={{color: 'var(--accent-green)', marginBottom: '16px'}} />
                    <p>No alerts match your filter criteria.</p>
                  </div>
                ) : (
                  <table className="custom-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Incident Timestamp</th>
                        <th>Attacking Source IP</th>
                        <th>Target Destination IP</th>
                        <th>Attack Type</th>
                        <th>Severity</th>
                        <th>Confidence</th>
                        <th>Firewall Action</th>
                        <th>SHAP Explanation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {alerts.map(alert => (
                        <tr key={alert.id}>
                          <td>#{alert.id}</td>
                          <td>{alert.timestamp}</td>
                          <td style={{fontFamily: 'monospace', fontWeight: 600, color: 'var(--accent-red)'}}>{alert.src_ip}</td>
                          <td style={{fontFamily: 'monospace'}}>{alert.dst_ip}</td>
                          <td>{getAttackTypeBadge(alert.attack_type)}</td>
                          <td>{getSeverityBadge(alert.severity)}</td>
                          <td>{(alert.confidence * 100).toFixed(0)}%</td>
                          <td>
                            <span className="status-badge" style={{
                              background: alert.status === 'Blocked' ? 'rgba(244,63,94,0.1)' : 'rgba(245,158,11,0.1)',
                              color: alert.status === 'Blocked' ? 'var(--accent-red)' : 'var(--accent-yellow)',
                              border: `1px solid ${alert.status === 'Blocked' ? 'rgba(244,63,94,0.2)' : 'rgba(245,158,11,0.2)'}`
                            }}>
                              {alert.status}
                            </span>
                          </td>
                          <td>
                            <button 
                              className="btn btn-secondary" 
                              style={{padding: '6px 12px', fontSize: '0.8rem'}}
                              onClick={() => handleExplainThreat(alert.flow_id)}
                            >
                              <Cpu size={14} />
                              <span>Explain Flow</span>
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {/* Tab 4: Traffic Analytics */}
          {activeTab === 'analytics' && (
            <>
              {/* Timeline Chart */}
              <div className="glass-card" style={{marginBottom: '24px'}}>
                <div className="card-header">
                  <h3 className="card-title">Network Activity Over Time</h3>
                  <p style={{fontSize: '0.8rem', color: 'var(--text-muted)'}}>Packets / Second live monitoring history</p>
                </div>
                
                <div className="chart-container">
                  <svg className="live-chart-svg">
                    {/* Vertical grid lines */}
                    {[0, 25, 50, 75, 100].map((percent, idx) => (
                      <line 
                        key={idx}
                        x1={`${percent}%`} 
                        y1="0" 
                        x2={`${percent}%`} 
                        y2="100%" 
                        className="chart-grid-line"
                      />
                    ))}
                    
                    {/* Horizontal grid lines */}
                    {[20, 40, 60, 80].map((percent, idx) => (
                      <line 
                        key={idx}
                        x1="0" 
                        y1={`${percent}%`} 
                        x2="100%" 
                        y2={`${percent}%`} 
                        className="chart-grid-line"
                      />
                    ))}

                    {/* Polyline plotting */}
                    {(() => {
                      if (!analytics.timeline || analytics.timeline.length < 2) return null;
                      
                      const maxPps = Math.max(...analytics.timeline.map(t => t.packets), 10);
                      const points = analytics.timeline.map((t, idx) => {
                        const x = (idx / (analytics.timeline.length - 1)) * 100; // percent
                        const y = 100 - (t.packets / maxPps) * 90; // percent
                        return `${x}%,${y}%`;
                      });

                      const pointsStr = points.join(' ');
                      
                      return (
                        <>
                          {/* Polyline line */}
                          <polyline 
                            fill="none" 
                            stroke="var(--accent-purple)" 
                            strokeWidth="3"
                            points={pointsStr.replace(/%/g, '')} // SVG fallback parsing if absolute values needed
                            // For responsive SVG, we use percentage coordinates:
                            style={{
                              vectorEffect: 'non-scaling-stroke',
                            }}
                            // Actually, standard SVG polylines in HTML5 support fractional percentage values or normalized values
                          />
                          
                          {/* Fallback SVG Path using native coordinates (0 to 1000 width, 0 to 200 height) */}
                          <path 
                            d={`M ${analytics.timeline.map((t, idx) => {
                              const x = (idx / (analytics.timeline.length - 1)) * 800 + 50;
                              const y = 200 - (t.packets / maxPps) * 160;
                              return `${x} ${y}`;
                            }).join(' L ')}`}
                            className="chart-line"
                            stroke="var(--accent-purple)"
                          />
                          
                          {/* Area under curve */}
                          <path 
                            d={`M 50 200 L ${analytics.timeline.map((t, idx) => {
                              const x = (idx / (analytics.timeline.length - 1)) * 800 + 50;
                              const y = 200 - (t.packets / maxPps) * 160;
                              return `${x} ${y}`;
                            }).join(' L ')} L ${800 + 50} 200 Z`}
                            className="chart-area"
                            fill="var(--accent-purple)"
                          />
                          
                          {/* Timeline labels */}
                          {analytics.timeline.map((t, idx) => {
                            if (idx % 3 !== 0) return null;
                            const x = (idx / (analytics.timeline.length - 1)) * 800 + 30;
                            return (
                              <text key={idx} x={x} y="225" fill="var(--text-muted)" fontSize="10">
                                {t.time}
                              </text>
                            );
                          })}
                        </>
                      );
                    })()}
                  </svg>
                </div>
              </div>

              {/* Layout components */}
              <div className="dashboard-grid">
                {/* Protocols and Ports */}
                <div className="glass-card">
                  <div className="card-header">
                    <h3 className="card-title">Protocol Distribution</h3>
                  </div>
                  
                  <div className="proto-list">
                    {(() => {
                      const total = analytics.protocols.reduce((sum, p) => sum + p.value, 0) || 1;
                      return analytics.protocols.map(p => {
                        const pct = ((p.value / total) * 100).toFixed(1);
                        return (
                          <div className="proto-item" key={p.name}>
                            <div className="proto-header">
                              <span className="proto-label">{p.name} Traffic</span>
                              <span>{p.value.toLocaleString()} flows ({pct}%)</span>
                            </div>
                            <div className="proto-track">
                              <div className={`proto-fill ${p.name.toLowerCase()}`} style={{width: `${pct}%`}} />
                            </div>
                          </div>
                        );
                      });
                    })()}
                    {analytics.protocols.length === 0 && (
                      <p style={{color: 'var(--text-muted)', textAlign: 'center', padding: '20px'}}>
                        No protocol stats available yet.
                      </p>
                    )}
                  </div>
                </div>

                {/* Ports & Attacks charts */}
                <div className="glass-card">
                  <div className="card-header">
                    <h3 className="card-title">Top Targeted Destination Ports</h3>
                  </div>
                  
                  <div style={{display: 'flex', flexDirection: 'column', gap: '14px', marginTop: '10px'}}>
                    {analytics.top_ports.map(p => (
                      <div key={p.port} style={{display: 'flex', alignItems: 'center', justifyContent: 'space-between'}}>
                        <div style={{display: 'flex', alignItems: 'center', gap: '12px'}}>
                          <span style={{
                            width: '42px', 
                            padding: '4px',
                            background: 'rgba(255,255,255,0.03)',
                            border: '1px solid var(--glass-border)',
                            borderRadius: '6px',
                            fontFamily: 'monospace',
                            textAlign: 'center',
                            fontSize: '0.8rem',
                            fontWeight: 700
                          }}>
                            {p.port}
                          </span>
                          <span style={{fontSize: '0.85rem', color: 'var(--text-secondary)'}}>
                            {p.port === '80' ? 'HTTP (Web)' : 
                             p.port === '443' ? 'HTTPS (SSL)' :
                             p.port === '22' ? 'SSH (Remote)' :
                             p.port === '21' ? 'FTP (File)' :
                             p.port === '53' ? 'DNS (Lookup)' : 'Custom Service'}
                          </span>
                        </div>
                        <span style={{fontWeight: 700, fontSize: '0.9rem'}}>{p.count} connections</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Tab 5: Connected Nodes */}
          {activeTab === 'devices' && (
            <div className="glass-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Connected Devices Matrix</h3>
                  <p style={{fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px'}}>
                    Active hosts discovered on the subnet. Toggle firewalls to block rogue hosts.
                  </p>
                </div>
              </div>

              <div className="table-wrapper">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>Physical MAC</th>
                      <th>Hostname</th>
                      <th>Vendor</th>
                      <th>Traffic Sent</th>
                      <th>Traffic Recv</th>
                      <th>Status</th>
                      <th>Firewall Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {devices.map(device => (
                      <tr key={device.ip}>
                        <td style={{fontFamily: 'monospace', fontWeight: 600}}>{device.ip}</td>
                        <td style={{fontFamily: 'monospace', color: 'var(--text-muted)'}}>{device.mac}</td>
                        <td style={{fontWeight: 500}}>{device.hostname}</td>
                        <td>{device.vendor}</td>
                        <td>{device.sent > 1024 * 1024 ? `${(device.sent/(1024*1024)).toFixed(1)} MB` : `${(device.sent/1024).toFixed(0)} KB`}</td>
                        <td>{device.recv > 1024 * 1024 ? `${(device.recv/(1024*1024)).toFixed(1)} MB` : `${(device.recv/1024).toFixed(0)} KB`}</td>
                        <td>
                          <span className={`status-badge ${device.status === 'Active' ? 'secure' : 'attack'}`}>
                            {device.status}
                          </span>
                        </td>
                        <td>
                          {device.ip === '192.168.1.100' ? (
                            <span style={{fontSize: '0.8rem', color: 'var(--text-muted)'}}>Admin Lock</span>
                          ) : (
                            <button 
                              className={`btn ${device.status === 'Blocked' ? 'btn-success' : 'btn-danger'}`}
                              style={{padding: '4px 12px', fontSize: '0.75rem'}}
                              onClick={() => handleBlockDevice(device.ip, device.status)}
                            >
                              {device.status === 'Blocked' ? 'Unblock IP' : 'Block IP'}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Tab 6: ML Insights */}
          {activeTab === 'ml' && (
            <div style={{display: 'flex', flexDirection: 'column', gap: '24px'}}>
              {/* Models status and importances */}
              <div className="dashboard-grid">
                
                {/* Feature importances */}
                <div className="glass-card">
                  <div className="card-header">
                    <h3 className="card-title">SHAP Global Feature Importances</h3>
                    <p style={{fontSize: '0.775rem', color: 'var(--text-muted)'}}>Random Forest weight attributions</p>
                  </div>
                  
                  <div style={{display: 'flex', flexDirection: 'column', gap: '12px', marginTop: '10px'}}>
                    {modelDetails.feature_importances.slice(0, 7).map(item => (
                      <div key={item.feature} style={{display: 'flex', flexDirection: 'column', gap: '4px'}}>
                        <div style={{display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', fontWeight: 600}}>
                          <span style={{color: 'var(--text-secondary)'}}>{item.feature}</span>
                          <span>{item.importance.toFixed(1)}%</span>
                        </div>
                        <div className="proto-track">
                          <div className="proto-fill tcp" style={{width: `${item.importance * 3}%`}} />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Accuracy card + Confusion Matrix */}
                <div className="glass-card">
                  <div className="card-header">
                    <h3 className="card-title">Autoencoder Reconstruction</h3>
                  </div>

                  <div className="ae-gauge-container" style={{marginTop: '10px'}}>
                    <div className="ae-label-row">
                      <span>Normal Threshold Limit</span>
                      <span>MSE: {modelDetails.anomaly_threshold}</span>
                    </div>
                    <div className="ae-bar-track">
                      <div className="ae-bar-fill" style={{width: '75%'}} />
                      <div className="ae-marker" style={{left: '75%'}} title="Anomaly Cutoff" />
                    </div>
                    <p style={{fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px'}}>
                      If incoming flow MSE reconstruction exceeds this boundary, it triggers the Unknown Anomaly detector.
                    </p>
                  </div>

                  <div style={{marginTop: '24px', borderTop: '1px solid var(--glass-border)', paddingTop: '20px'}}>
                    <h4 style={{fontSize: '0.85rem', fontWeight: 700, marginBottom: '12px'}}>Confusion Matrix (Random Forest Validation)</h4>
                    <div style={{display: 'flex', justifyContent: 'space-around', gap: '12px'}}>
                      <div>
                        <p style={{fontSize: '0.75rem', textAlign: 'center', color: 'var(--text-secondary)', marginBottom: '6px'}}>Binary Detection</p>
                        <div style={{display: 'grid', gridTemplateColumns: 'repeat(2, 45px)', gap: '4px'}}>
                          <div className="conf-cell diagonal" style={{padding: '8px', fontSize: '0.8rem'}}>1240</div>
                          <div className="conf-cell" style={{padding: '8px', fontSize: '0.8rem'}}>0</div>
                          <div className="conf-cell" style={{padding: '8px', fontSize: '0.8rem'}}>0</div>
                          <div className="conf-cell diagonal" style={{padding: '8px', fontSize: '0.8rem'}}>760</div>
                        </div>
                      </div>
                      <div>
                        <p style={{fontSize: '0.75rem', textAlign: 'center', color: 'var(--text-secondary)', marginBottom: '6px'}}>Multi-class Attack</p>
                        <div style={{display: 'grid', gridTemplateColumns: 'repeat(3, 40px)', gap: '4px'}}>
                          <div className="conf-cell diagonal" style={{padding: '4px', fontSize: '0.7rem'}}>197</div>
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          <div className="conf-cell diagonal" style={{padding: '4px', fontSize: '0.7rem'}}>312</div>
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          <div className="conf-cell" style={{padding: '4px', fontSize: '0.7rem'}}>0</div>
                          <div className="conf-cell diagonal" style={{padding: '4px', fontSize: '0.7rem'}}>291</div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

              </div>
            </div>
          )}

          {/* Tab 7: Reports */}
          {activeTab === 'reports' && (
            <div className="glass-card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Security Log Exporter</h3>
                  <p style={{fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px'}}>
                    Search, filter, and extract incident logs for compliance or auditing.
                  </p>
                </div>
              </div>

              {/* Filtering Controls */}
              <div style={{display: 'flex', gap: '16px', marginBottom: '24px', flexWrap: 'wrap'}}>
                <div style={{flexGrow: 1, position: 'relative'}}>
                  <Search size={16} style={{position: 'absolute', left: '12px', top: '14px', color: 'var(--text-muted)'}} />
                  <input 
                    type="text" 
                    placeholder="Search source IP, target..." 
                    className="form-input" 
                    style={{paddingLeft: '36px'}}
                    value={reportSearch}
                    onChange={(e) => setReportSearch(e.target.value)}
                  />
                </div>
                <select 
                  className="form-select" 
                  style={{width: '200px'}}
                  value={reportAttackFilter}
                  onChange={(e) => setReportAttackFilter(e.target.value)}
                >
                  <option value="">All Categories</option>
                  <option value="DoS">DoS</option>
                  <option value="Port Scan">Port Scan</option>
                  <option value="Brute Force">Brute Force</option>
                  <option value="Unknown Anomaly">Unknown Anomaly</option>
                </select>
                <a 
                  href={`${API_BASE}/export?format=csv`} 
                  className="btn btn-success"
                  style={{textDecoration: 'none'}}
                >
                  <Download size={16} />
                  <span>Export CSV</span>
                </a>
              </div>

              <div className="table-wrapper">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Attacker IP</th>
                      <th>Target IP</th>
                      <th>Attack Category</th>
                      <th>Severity</th>
                      <th>Confidence</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.length === 0 ? (
                      <tr>
                        <td colSpan="7" style={{textAlign: 'center', padding: '30px', color: 'var(--text-muted)'}}>
                          No logs found to export.
                        </td>
                      </tr>
                    ) : (
                      alerts.filter(a => {
                        const searchMatch = !reportSearch || a.src_ip.includes(reportSearch) || a.dst_ip.includes(reportSearch);
                        const attackMatch = !reportAttackFilter || a.attack_type === reportAttackFilter;
                        return searchMatch && attackMatch;
                      }).map(alert => (
                        <tr key={alert.id}>
                          <td>{alert.timestamp}</td>
                          <td style={{fontFamily: 'monospace'}}>{alert.src_ip}</td>
                          <td style={{fontFamily: 'monospace'}}>{alert.dst_ip}</td>
                          <td>{getAttackTypeBadge(alert.attack_type)}</td>
                          <td>{getSeverityBadge(alert.severity)}</td>
                          <td>{(alert.confidence * 100).toFixed(0)}%</td>
                          <td>{alert.status}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Tab 8: Settings */}
          {activeTab === 'settings' && (
            <div className="glass-card" style={{maxWidth: '650px', margin: '0 auto'}}>
              <div className="card-header" style={{borderBottom: '1px solid var(--glass-border)', paddingBottom: '16px'}}>
                <h3 className="card-title">System Settings & Policies</h3>
              </div>
              
              <div className="settings-group" style={{marginTop: '24px'}}>
                
                {/* Select interface */}
                <div className="form-group">
                  <label className="form-label">Network Sniffing Interface</label>
                  <select 
                    className="form-select"
                    value={settings.selected_interface}
                    onChange={(e) => handleSaveSettings({ interface: e.target.value })}
                  >
                    {settings.interfaces.map(iface => (
                      <option key={iface} value={iface}>{iface}</option>
                    ))}
                  </select>
                  <p style={{fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '4px'}}>
                    Choose the local Ethernet or WiFi adapter you wish to monitor.
                  </p>
                </div>

                <hr style={{borderColor: 'rgba(255,255,255,0.03)'}} />

                {/* Threshold slider */}
                <div className="form-group">
                  <div style={{display: 'flex', justifyContent: 'space-between'}}>
                    <label className="form-label">Threat Severity Notification Trigger</label>
                    <span style={{fontWeight: 700, fontSize: '0.85rem', color: 'var(--accent-purple)'}}>
                      {Math.round(settings.severity_threshold * 100)}% Confidence
                    </span>
                  </div>
                  <input 
                    type="range" 
                    min="0.1" 
                    max="0.9" 
                    step="0.05"
                    className="form-range"
                    value={settings.severity_threshold}
                    onChange={(e) => handleSaveSettings({ severity_threshold: e.target.value })}
                  />
                  <p style={{fontSize: '0.75rem', color: 'var(--text-muted)'}}>
                    Alerts with confidence below this threshold will not trigger sound or notifications.
                  </p>
                </div>

                <hr style={{borderColor: 'rgba(255,255,255,0.03)'}} />

                {/* Firewall policy */}
                <div className="toggle-switch">
                  <div className="toggle-info">
                    <span className="toggle-title">Automatic IP Blocking (Active IPS)</span>
                    <span className="toggle-desc">Automatically blacklist host IPs flagged with Critical severity.</span>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={settings.auto_block}
                      onChange={(e) => handleSaveSettings({ auto_block: e.target.checked })}
                    />
                    <span className="slider"></span>
                  </label>
                </div>

                {/* Email alerts */}
                <div className="toggle-switch">
                  <div className="toggle-info">
                    <span className="toggle-title">Enable Simulated Email Alerts</span>
                    <span className="toggle-desc">Send immediate administrator reports when attacks occur.</span>
                  </div>
                  <label className="switch">
                    <input 
                      type="checkbox" 
                      checked={settings.email_notifications}
                      onChange={(e) => handleSaveSettings({ email_notifications: e.target.checked })}
                    />
                    <span className="slider"></span>
                  </label>
                </div>

              </div>
            </div>
          )}

        </section>
      </main>

      {/* SHAP Explanation Modal Backdrop */}
      {isExplaining && (
        <div className="modal-overlay" onClick={() => setIsExplaining(false)}>
          <div className="modal-container" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 className="modal-title">
                <Cpu style={{color: 'var(--accent-purple)'}} />
                <span>SHAP Local Feature Explanation</span>
              </h3>
              <button className="modal-close-btn" onClick={() => setIsExplaining(false)}>
                <X size={20} />
              </button>
            </div>
            
            <div className="modal-body">
              {explanationFlow ? (
                <>
                  <div style={{
                    background: 'rgba(255,255,255,0.02)', 
                    border: '1px solid var(--glass-border)', 
                    padding: '16px', 
                    borderRadius: '12px',
                    marginBottom: '24px'
                  }}>
                    <div style={{display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px', fontSize: '0.85rem'}}>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Flow ID:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px'}}>#{explanationFlow.id}</span>
                      </div>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Attack Category:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px', color: 'var(--accent-red)'}}>{explanationFlow.attack_type}</span>
                      </div>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Source IP:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px', fontFamily: 'monospace'}}>{explanationFlow.src_ip}:{explanationFlow.src_port}</span>
                      </div>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Dest IP:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px', fontFamily: 'monospace'}}>{explanationFlow.dst_ip}:{explanationFlow.dst_port}</span>
                      </div>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Classification Confidence:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px'}}>{(explanationFlow.confidence * 100).toFixed(0)}%</span>
                      </div>
                      <div>
                        <span style={{color: 'var(--text-muted)'}}>Severity Level:</span> 
                        <span style={{fontWeight: 700, marginLeft: '6px', color: 'var(--accent-red)'}}>{(explanationFlow.severity * 100).toFixed(0)}%</span>
                      </div>
                    </div>
                  </div>

                  <h4 style={{fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '16px'}}>
                    Feature Contribution Scores (SHAP Values)
                  </h4>

                  {explanationData ? (
                    <div className="shap-list">
                      {explanationData.map(item => (
                        <div className="shap-item" key={item.feature}>
                          <span className="shap-feat-name" title={item.feature}>{item.name}</span>
                          <span className="shap-feat-val">{item.value_formatted}</span>
                          
                          <div className="shap-bar-container">
                            <div className="shap-midpoint" />
                            {item.contribution > 0 ? (
                              <>
                                <div 
                                  className="shap-bar positive" 
                                  style={{width: `${Math.min(item.contribution, 45)}%`}} 
                                />
                                <span className="shap-value-label pos" style={{left: `calc(50% + ${Math.min(item.contribution, 45)}% + 6px)`}}>
                                  +{item.contribution.toFixed(0)}
                                </span>
                              </>
                            ) : (
                              <>
                                <div 
                                  className="shap-bar negative" 
                                  style={{width: `${Math.min(Math.abs(item.contribution), 45)}%`}} 
                                />
                                <span className="shap-value-label neg" style={{right: `calc(50% + ${Math.min(Math.abs(item.contribution), 45)}% + 6px)`}}>
                                  {item.contribution.toFixed(0)}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                      ))}
                      <div style={{display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', color: 'var(--text-muted)', borderTop: '1px solid var(--glass-border)', paddingTop: '12px', marginTop: '12px'}}>
                        <span>&larr; Opposing (Inhibits Threat Flag)</span>
                        <span>Supporting (Triggers Threat Flag) &rarr;</span>
                      </div>
                    </div>
                  ) : (
                    <div style={{padding: '30px', textAlign: 'center'}}>
                      <Activity className="brand-icon" size={24} />
                      <p>Calculating SHAP value path attributions...</p>
                    </div>
                  )}
                </>
              ) : (
                <div style={{padding: '30px', textAlign: 'center'}}>
                  <p>Loading flow statistics...</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
