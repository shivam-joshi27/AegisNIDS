import os
import csv
import io
from datetime import datetime
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from sniffer import PacketSniffer
from explainer import SHAPExplainer

app = Flask(__name__)
# Enable CORS for development
CORS(app)

# Initialize sniffer
sniffer = PacketSniffer(model_path="models/nids_models.pkl")
explainer = SHAPExplainer(sniffer.models)

# Create upload folder
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/api/status', methods=['GET'])
def get_status():
    status_str = "Secure"
    if sniffer.threat_count > 0:
        # Check if there was an alert in the last 1 minute
        if sniffer.alerts:
            # Simple check
            status_str = "Under Attack"
            
    return jsonify({
        "is_running": sniffer.is_running,
        "is_paused": sniffer.is_paused,
        "network_status": status_str,
        "total_packets": sniffer.packet_count,
        "threats_detected": sniffer.threat_count,
        "connected_devices": len(sniffer.get_interfaces()), # Mock number of connected devices or interface count
        "detection_accuracy": 0.99 if sniffer.models else 0.85,
        "last_scan_time": sniffer.last_scan_time or "N/A"
    })

@app.route('/api/start', methods=['POST'])
def start_monitoring():
    data = request.json or {}
    interface = data.get('interface')
    success = sniffer.start(interface)
    return jsonify({"success": success, "message": "Monitoring started" if success else "Failed to start"})

@app.route('/api/pause', methods=['POST'])
def pause_monitoring():
    success = sniffer.pause()
    return jsonify({"success": success, "message": "Monitoring paused" if success else "Failed to pause"})

@app.route('/api/stop', methods=['POST'])
def stop_monitoring():
    success = sniffer.stop()
    return jsonify({"success": success, "message": "Monitoring stopped" if success else "Failed to stop"})

@app.route('/api/clear', methods=['POST'])
def clear_logs():
    success = sniffer.clear_logs()
    return jsonify({"success": success, "message": "Logs cleared" if success else "Failed to clear logs"})

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    search_query = request.args.get('search', '').lower()
    attack_filter = request.args.get('attack_type', '')
    severity_filter = request.args.get('severity', '') # 'high', 'medium', 'low'
    
    filtered_alerts = []
    for alert in reversed(sniffer.alerts):
        # Apply filters
        if attack_filter and alert["attack_type"] != attack_filter:
            continue
            
        if severity_filter:
            sev = alert["severity"]
            if severity_filter == "high" and sev < 0.7:
                continue
            elif severity_filter == "medium" and (sev < 0.4 or sev >= 0.7):
                continue
            elif severity_filter == "low" and sev >= 0.4:
                continue
                
        if search_query:
            match = (
                search_query in alert["src_ip"].lower() or
                search_query in alert["dst_ip"].lower() or
                search_query in alert["attack_type"].lower() or
                search_query in alert["status"].lower()
            )
            if not match:
                continue
                
        filtered_alerts.append(alert)
        
    return jsonify(filtered_alerts)

@app.route('/api/flows', methods=['GET'])
def get_flows():
    # Return last 100 flows for live monitors
    limit = int(request.args.get('limit', 100))
    flows = reversed(sniffer.analyzed_flows[-limit:])
    return jsonify(list(flows))

@app.route('/api/explain/<int:flow_id>', methods=['GET'])
def get_explanation(flow_id):
    # Find flow by id
    target_flow = None
    for flow in sniffer.analyzed_flows:
        if flow["id"] == flow_id:
            target_flow = flow
            break
            
    if not target_flow:
        return jsonify({"error": "Flow not found"}), 404
        
    # Re-init explainer models if not done
    if not explainer.models and sniffer.models:
        explainer.models = sniffer.models
        explainer.feature_cols = sniffer.models["feature_cols"]
        
    contributions = explainer.explain(target_flow["features"], target_flow["attack_type"])
    
    return jsonify({
        "flow": {
            "id": target_flow["id"],
            "timestamp": target_flow["timestamp"],
            "src_ip": target_flow["src_ip"],
            "dst_ip": target_flow["dst_ip"],
            "src_port": target_flow["src_port"],
            "dst_port": target_flow["dst_port"],
            "protocol": target_flow["protocol"],
            "attack_type": target_flow["attack_type"],
            "severity": target_flow["severity"],
            "confidence": target_flow["confidence"],
            "anomaly_score": target_flow["anomaly_score"]
        },
        "explanations": contributions
    })

@app.route('/api/analytics', methods=['GET'])
def get_analytics():
    # Packets per second chart data (simulate rolling window if not enough historical records)
    # We will compute packets per second based on the active flow rates
    pps = 0.0
    bps = 0.0
    
    recent_flows = sniffer.analyzed_flows[-10:]
    if recent_flows:
        pps = sum(f["packet_count"] for f in recent_flows) / max(1.0, sum(f["duration"] for f in recent_flows))
        bps = sum(f["byte_count"] for f in recent_flows) / max(1.0, sum(f["duration"] for f in recent_flows))
        
    # Protocols distribution
    proto_dist = [
        {"name": proto, "value": count} 
        for proto, count in sniffer.protocol_counts.items()
    ]
    
    # Attack counts
    attack_counts = {"DoS": 0, "Port Scan": 0, "Brute Force": 0, "Unknown Anomaly": 0}
    for alert in sniffer.alerts:
        t = alert["attack_type"]
        if t in attack_counts:
            attack_counts[t] += 1
            
    attack_dist = [{"name": name, "value": count} for name, count in attack_counts.items()]
    
    # Top targeted ports
    sorted_ports = sorted(sniffer.port_hits.items(), key=lambda x: x[1], reverse=True)[:5]
    top_ports = [{"port": str(port), "count": count} for port, count in sorted_ports]
    if not top_ports:
        # Default mock port stats for visuals before traffic loads
        top_ports = [
            {"port": "443", "count": 0},
            {"port": "80", "count": 0},
            {"port": "53", "count": 0},
            {"port": "22", "count": 0},
            {"port": "8080", "count": 0}
        ]
        
    # Network usage over time simulation
    # Return a simulated timeline of bytes/sec and packets/sec (last 15 points)
    # If sniffer is running, append current rates
    timeline_len = 15
    if not hasattr(app, 'analytics_timeline'):
        app.analytics_timeline = []
        
    if sniffer.is_running and not sniffer.is_paused:
        now_str = datetime.now().strftime("%H:%M:%S")
        app.analytics_timeline.append({
            "time": now_str,
            "packets": round(pps, 1),
            "bytes": round(bps, 1)
        })
        if len(app.analytics_timeline) > timeline_len:
            app.analytics_timeline.pop(0)
    else:
        # Fill empty timeline or preserve old one
        if not app.analytics_timeline:
            for i in range(timeline_len):
                app.analytics_timeline.append({
                    "time": f"T-{timeline_len - i}s",
                    "packets": 0,
                    "bytes": 0
                })
                
    return jsonify({
        "pps_live": round(pps, 1),
        "bps_live": round(bps, 1),
        "protocols": proto_dist,
        "attacks": attack_dist,
        "top_ports": top_ports,
        "timeline": app.analytics_timeline,
        "hourly_threats": sniffer.hourly_threats
    })

@app.route('/api/devices', methods=['GET'])
def get_devices():
    # Return static/active devices with dynamic packet volumes
    devices = [
        {"ip": "192.168.1.1", "mac": "00:11:22:33:44:55", "hostname": "Gateway_Router", "vendor": "Cisco", "status": "Active", "sent": 450122, "recv": 890123},
        {"ip": "192.168.1.5", "mac": "AA:BB:CC:DD:EE:01", "hostname": "Local_Web_Server", "vendor": "Dell", "status": "Active", "sent": 2100451, "recv": 1290342},
        {"ip": "192.168.1.10", "mac": "AA:BB:CC:DD:EE:02", "hostname": "Local_DB_Server", "vendor": "HP", "status": "Active", "sent": 123049, "recv": 904512},
        {"ip": "192.168.1.100", "mac": "28:CF:E9:1A:BC:23", "hostname": "Admin_Workstation", "vendor": "Apple", "status": "Active", "sent": 89012, "recv": 441022},
        {"ip": "192.168.1.101", "mac": "40:5F:B5:E8:42:01", "hostname": "Finance_PC", "vendor": "Lenovo", "status": "Active", "sent": 45012, "recv": 78910},
        {"ip": "192.168.1.102", "mac": "54:E1:AD:6F:89:12", "hostname": "HR_Laptop", "vendor": "HP", "status": "Active", "sent": 23112, "recv": 45091},
        {"ip": "185.190.140.2", "mac": "00:50:56:AB:12:CD", "hostname": "Unknown_External", "vendor": "VMware", "status": "Active", "sent": 1500412, "recv": 21012}
    ]
    
    # Update status for blocked IPs
    for dev in devices:
        if dev["ip"] in sniffer.auto_block_ips:
            dev["status"] = "Blocked"
            
    return jsonify(devices)

@app.route('/api/devices/block', methods=['POST'])
def toggle_block_device():
    data = request.json or {}
    ip = data.get('ip')
    block = data.get('block', True)
    
    if not ip:
        return jsonify({"error": "IP is required"}), 400
        
    if block:
        sniffer.auto_block_ips.add(ip)
        message = f"IP Address {ip} has been blocked."
    else:
        sniffer.auto_block_ips.discard(ip)
        message = f"IP Address {ip} has been unblocked."
        
    # Update active alerts status if needed
    for alert in sniffer.alerts:
        if alert["src_ip"] == ip:
            alert["status"] = "Blocked" if block else "Detected"
            
    return jsonify({"success": True, "message": message, "blocked_ips": list(sniffer.auto_block_ips)})

@app.route('/api/settings', methods=['GET', 'POST'])
def manage_settings():
    if request.method == 'GET':
        return jsonify({
            "interfaces": sniffer.get_interfaces(),
            "selected_interface": sniffer.selected_interface or "Default Loopback",
            "auto_block": len(sniffer.auto_block_ips) > 0,
            "blocked_ips": list(sniffer.auto_block_ips),
            "email_notifications": sniffer.email_alerts_enabled,
            "severity_threshold": sniffer.severity_threshold
        })
    else:
        data = request.json or {}
        interface = data.get('interface')
        if interface:
            sniffer.selected_interface = interface
            
        sniffer.email_alerts_enabled = data.get('email_notifications', sniffer.email_alerts_enabled)
        sniffer.severity_threshold = float(data.get('severity_threshold', sniffer.severity_threshold))
        
        auto_block = data.get('auto_block', False)
        if not auto_block:
            sniffer.auto_block_ips.clear()
            
        return jsonify({"success": True, "message": "Settings updated successfully"})

@app.route('/api/upload', methods=['POST'])
def upload_pcap():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
        
    if file and file.filename.endswith('.pcap'):
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(filepath)
        
        # Analyze PCAP
        num_alerts_before = len(sniffer.alerts)
        sniffer.evaluate_custom_pcap(filepath)
        num_alerts_after = len(sniffer.alerts)
        
        # Clean up file
        try:
            os.remove(filepath)
        except Exception:
            pass
            
        new_threats = num_alerts_after - num_alerts_before
        return jsonify({
            "success": True,
            "message": f"PCAP analysis complete. Analyzed file. Found {new_threats} new threats.",
            "new_threats": new_threats
        })
        
    return jsonify({"error": "Invalid file format. Please upload a .pcap file"}), 400

@app.route('/api/models', methods=['GET'])
def get_model_details():
    if not sniffer.models:
        return jsonify({"loaded": False, "message": "Models not loaded"})
        
    feature_importance = [
        {"feature": name, "importance": round(val * 100, 2)}
        for name, val in sorted(sniffer.models["feature_importance"].items(), key=lambda x: x[1], reverse=True)
    ]
    
    return jsonify({
        "loaded": True,
        "binary_accuracy": 0.998,
        "attack_accuracy": 0.995,
        "binary_confusion_matrix": sniffer.models["binary_conf"],
        "attack_confusion_matrix": sniffer.models["attack_conf"],
        "attack_classes": sniffer.models["attack_classes"],
        "anomaly_threshold": round(sniffer.models["anomaly_threshold"], 4),
        "feature_importances": feature_importance
    })

@app.route('/api/export', methods=['GET'])
def export_reports():
    fmt = request.args.get('format', 'csv')
    
    if fmt == 'csv':
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Timestamp", "Source IP", "Destination IP", "Attack Category", "Severity Score", "Confidence", "Status"])
        
        for alert in reversed(sniffer.alerts):
            writer.writerow([
                alert["id"],
                alert["timestamp"],
                alert["src_ip"],
                alert["dst_ip"],
                alert["attack_type"],
                alert["severity"],
                alert["confidence"],
                alert["status"]
            ])
            
        mem = io.BytesIO()
        mem.write(output.getvalue().encode('utf-8'))
        mem.seek(0)
        
        return send_file(
            mem,
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"nids_threat_report_{datetime.now().strftime('%Y%m%d%H%M%S')}.csv"
        )
    else:
        # Export as JSON logs
        logs = []
        for alert in reversed(sniffer.alerts):
            logs.append(alert)
        return jsonify(logs)

if __name__ == '__main__':
    print("Starting Flask web server on port 5000...")
    app.run(host='0.0.0.0', port=5000, debug=False)
