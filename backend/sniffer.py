import os
import time
import pickle
import random
import threading
import socket
from datetime import datetime
import numpy as np

# Try to import scapy for live network sniffing
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class PacketSniffer:
    def __init__(self, model_path="models/nids_models.pkl"):
        self.model_path = model_path
        self.models = None
        self.is_running = False
        self.is_paused = False
        self.sniffer_thread = None
        
        # Performance/Analytics Logs & Stats
        self.alerts = []
        self.analyzed_flows = []
        self.packet_count = 0
        self.threat_count = 0
        self.last_scan_time = None
        
        # Analytics counters
        self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}
        self.packets_per_second_history = []
        self.port_hits = {}
        self.hourly_threats = [0] * 24
        
        # Active flows dictionary: key is 5-tuple -> (src_ip, dst_ip, src_port, dst_port, proto)
        self.active_flows = {}
        self.flow_timeout = 10.0 # seconds
        
        # Settings
        self.selected_interface = None
        self.auto_block_ips = set()
        self.email_alerts_enabled = False
        self.severity_threshold = 0.5
        
        # Load ML models
        self.load_models()

    def load_models(self):
        try:
            if os.path.exists(self.model_path):
                with open(self.model_path, "rb") as f:
                    self.models = pickle.load(f)
                print("Models loaded successfully in sniffer.")
            else:
                print(f"Warning: Model file not found at {self.model_path}. Sniffer will use dummy predictions.")
        except Exception as e:
            print(f"Error loading models: {e}. Falling back to dummy predictions.")

    def get_interfaces(self):
        interfaces = []
        # Return socket-based interfaces as a cross-platform fallback
        try:
            # Get local hostname
            hostname = socket.gethostname()
            # Get IP addresses associated with local host
            addrs = socket.gethostbyname_ex(hostname)[2]
            for i, addr in enumerate(addrs):
                interfaces.append(f"Interface {i}: {addr}")
        except Exception:
            pass
        
        # Add scapy interfaces if available
        if SCAPY_AVAILABLE:
            try:
                from scapy.all import get_if_list
                for iface in get_if_list():
                    if iface not in interfaces:
                        interfaces.append(iface)
            except Exception:
                pass
                
        if not interfaces:
            interfaces = ["Default Loopback", "Ethernet Adapter", "Wi-Fi Adapter"]
            
        return interfaces

    def start(self, interface=None):
        if self.is_running:
            self.is_paused = False
            return True
            
        self.selected_interface = interface
        self.is_running = True
        self.is_paused = False
        self.last_scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        self.sniffer_thread = threading.Thread(target=self._run_sniffing, daemon=True)
        self.sniffer_thread.start()
        return True

    def pause(self):
        if self.is_running:
            self.is_paused = True
            return True
        return False

    def stop(self):
        if self.is_running:
            self.is_running = False
            self.is_paused = False
            if self.sniffer_thread:
                self.sniffer_thread.join(timeout=1.0)
            return True
        return False

    def clear_logs(self):
        self.alerts = []
        self.analyzed_flows = []
        self.packet_count = 0
        self.threat_count = 0
        self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}
        self.port_hits = {}
        self.packets_per_second_history = []
        return True

    def _run_sniffing(self):
        print("Starting sniffing...")
        
        # Try real sniffing first if Scapy is available and we are not simulating
        use_simulation = True
        if SCAPY_AVAILABLE:
            try:
                # Test if we can listen (might fail on Windows if not admin or no Npcap)
                # We do a short sniff to test
                print("Testing live scapy capture...")
                sniff(count=1, timeout=0.5, store=False)
                use_simulation = False
                print("Live scapy capture test passed! Sniffing live traffic.")
            except Exception as e:
                print(f"Scapy live capture failed to initialize: {e}. Falling back to simulation mode.")
                
        if use_simulation:
            self._run_simulation()
        else:
            self._run_live_sniffing()

    def _run_live_sniffing(self):
        def prn_callback(pkt):
            if not self.is_running:
                return True # triggers stop (scapy doesn't automatically stop but we handle it)
            if self.is_paused:
                return
                
            self.packet_count += 1
            self._process_scapy_packet(pkt)
            
        # Run scapy sniff
        iface = self.selected_interface
        if iface and "Interface" in iface:
            # Parse out IP address if socket fallback was selected
            try:
                iface = iface.split(": ")[1]
            except Exception:
                iface = None
                
        try:
            sniff(
                iface=iface,
                prn=prn_callback,
                store=False,
                stop_filter=lambda p: not self.is_running
            )
        except Exception as e:
            print(f"Error in scapy sniff loop: {e}. Switching to simulation.")
            self._run_simulation()

    def _process_scapy_packet(self, pkt):
        if not pkt.haslayer(IP):
            return
            
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        proto_num = pkt[IP].proto
        
        proto = "TCP"
        src_port = 0
        dst_port = 0
        flags = ""
        
        if pkt.haslayer(TCP):
            proto = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = str(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            proto = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
            
        self.protocol_counts[proto] = self.protocol_counts.get(proto, 0) + 1
        if dst_port > 0:
            self.port_hits[dst_port] = self.port_hits.get(dst_port, 0) + 1
            
        # Update flow stats
        flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
        now = time.time()
        
        # Clean up old flows occasionally
        if len(self.active_flows) > 500:
            self._prune_flows(now)
            
        if flow_key not in self.active_flows:
            self.active_flows[flow_key] = {
                "start_time": now,
                "last_time": now,
                "packet_count": 0,
                "byte_count": 0,
                "syn_count": 0,
                "ack_count": 0,
                "fin_count": 0,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto
            }
            
        flow = self.active_flows[flow_key]
        flow["last_time"] = now
        flow["packet_count"] += 1
        flow["byte_count"] += len(pkt)
        
        if "S" in flags: flow["syn_count"] += 1
        if "A" in flags: flow["ack_count"] += 1
        if "F" in flags: flow["fin_count"] += 1
        
        # Evaluate flow after it accumulates some packets (e.g. every 5 packets or duration > 1s)
        if flow["packet_count"] % 5 == 0 or (now - flow["start_time"]) > 1.0:
            self._evaluate_flow(flow, src_ip, dst_ip)

    def _prune_flows(self, now):
        expired = [k for k, f in self.active_flows.items() if now - f["last_time"] > self.flow_timeout]
        for k in expired:
            del self.active_flows[k]

    def _run_simulation(self):
        # Fallback simulation loop
        print("Simulated network monitoring active...")
        ips = [
            "192.168.1.100", "192.168.1.101", "192.168.1.102", "192.168.1.103", 
            "10.0.0.15", "10.0.0.42", "8.8.8.8", "1.1.1.1", "185.190.140.2"
        ]
        servers = ["192.168.1.5", "192.168.1.10", "10.0.0.1"]
        
        # Simulation loop runs while running
        while self.is_running:
            if self.is_paused:
                time.sleep(0.5)
                continue
                
            # Randomize packet batch
            batch_size = random.randint(10, 40)
            self.packet_count += batch_size
            
            # Determine if we should simulate an attack connection
            # ~5% chance per batch of generating an attack flow
            is_attack = random.random() < 0.08
            
            if is_attack:
                attack_type = random.choice(["DoS", "Port Scan", "Brute Force"])
                src_ip = random.choice(["185.190.140.2", "45.227.254.10", "198.51.100.42", "203.0.113.15"])
                dst_ip = random.choice(servers)
                
                # Construct simulated flow features for attack
                if attack_type == "DoS":
                    duration = random.uniform(0.1, 1.0)
                    packet_count = random.randint(600, 2000)
                    byte_count = packet_count * random.randint(40, 80)
                    syn_count = int(packet_count * random.uniform(0.9, 1.0))
                    ack_count = random.randint(0, 10)
                    fin_count = 0
                    src_port = random.randint(1024, 65535)
                    dst_port = random.choice([80, 443])
                    proto = "TCP"
                elif attack_type == "Port Scan":
                    duration = random.uniform(0.05, 0.3)
                    packet_count = random.randint(15, 60)
                    byte_count = packet_count * 40
                    syn_count = packet_count
                    ack_count = 0
                    fin_count = 0
                    src_port = random.randint(1024, 65535)
                    dst_port = random.randint(1, 1024)
                    proto = "TCP" if random.random() < 0.9 else "UDP"
                else: # Brute Force
                    duration = random.uniform(5.0, 15.0)
                    packet_count = random.randint(150, 500)
                    byte_count = packet_count * random.randint(120, 200)
                    syn_count = random.randint(10, 20)
                    ack_count = packet_count - syn_count - 5
                    fin_count = random.randint(5, 10)
                    src_port = random.randint(1024, 65535)
                    dst_port = random.choice([22, 21])
                    proto = "TCP"
            else:
                # Normal Traffic flow
                src_ip = random.choice(ips)
                dst_ip = random.choice(servers + ips)
                while dst_ip == src_ip:
                    dst_ip = random.choice(servers + ips)
                duration = np.random.exponential(scale=1.0) + 0.05
                packet_count = random.randint(2, 40)
                byte_count = packet_count * random.randint(100, 1200)
                syn_count = random.randint(1, 3)
                ack_count = max(0, packet_count - syn_count - random.randint(0, 2))
                fin_count = random.randint(0, 2)
                src_port = random.randint(1024, 65535)
                dst_port = random.choice([80, 443, 53, 22, 3000, 8080])
                proto = random.choice(["TCP", "TCP", "TCP", "UDP", "UDP", "ICMP"])
                
            # Log Protocol details
            self.protocol_counts[proto] = self.protocol_counts.get(proto, 0) + batch_size
            self.port_hits[dst_port] = self.port_hits.get(dst_port, 0) + 1
            
            # Pack flow dict
            flow = {
                "start_time": time.time() - duration,
                "last_time": time.time(),
                "packet_count": packet_count,
                "byte_count": byte_count,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "fin_count": fin_count,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto
            }
            
            self._evaluate_flow(flow, src_ip, dst_ip)
            time.sleep(random.uniform(0.3, 0.8)) # Rate of simulated traffic

    def _evaluate_flow(self, flow, src_ip, dst_ip):
        # Format the 13 features
        duration = flow["last_time"] - flow["start_time"]
        if duration <= 0: duration = 0.001
        
        packet_count = flow["packet_count"]
        byte_count = flow["byte_count"]
        packet_rate = packet_count / duration
        byte_rate = byte_count / duration
        
        syn_count = flow["syn_count"]
        ack_count = flow["ack_count"]
        fin_count = flow["fin_count"]
        src_port = flow["src_port"]
        dst_port = flow["dst_port"]
        
        is_tcp = 1 if flow["proto"] == "TCP" else 0
        is_udp = 1 if flow["proto"] == "UDP" else 0
        is_icmp = 1 if flow["proto"] == "ICMP" else 0
        
        features = [
            duration, packet_count, packet_rate, byte_count, byte_rate,
            syn_count, ack_count, fin_count, src_port, dst_port,
            is_tcp, is_udp, is_icmp
        ]
        
        # Analyze using models (or fallbacks)
        is_malicious = 0
        confidence = 0.95
        attack_type = "Normal"
        anomaly_score = 0.05
        
        if self.models:
            try:
                # Scale features
                scaler = self.models["scaler"]
                features_scaled = scaler.transform([features])
                
                # 1. Binary Detection
                binary_rf = self.models["binary_rf"]
                binary_pred = binary_rf.predict(features_scaled)[0]
                binary_probs = binary_rf.predict_proba(features_scaled)[0]
                
                # 2. Autoencoder reconstruction error
                autoencoder = self.models["autoencoder"]
                scaler_norm = self.models["scaler_norm"]
                
                # Anomaly detection check (reconstruct scaled normal features)
                features_norm_scaled = scaler_norm.transform([features])
                recon = autoencoder.predict(features_norm_scaled)
                recon_err = np.mean((features_norm_scaled - recon) ** 2)
                threshold = self.models["anomaly_threshold"]
                
                # Autoencoder anomaly score relative to threshold
                anomaly_score = float(recon_err / threshold)
                
                # If error is way higher than threshold, or binary says malicious:
                if binary_pred == 1 or anomaly_score > 1.2:
                    is_malicious = 1
                    # 3. Multi-class Attack Classification
                    attack_rf = self.models["attack_rf"]
                    scaler_mal = self.models["scaler_mal"]
                    features_mal_scaled = scaler_mal.transform([features])
                    
                    attack_pred = attack_rf.predict(features_mal_scaled)[0]
                    attack_probs = attack_rf.predict_proba(features_mal_scaled)[0]
                    confidence = float(np.max(attack_probs))
                    attack_type = attack_pred
                    
                    # If autoencoder caught it but RF didn't, classify as "Unknown Anomaly"
                    if binary_pred == 0:
                        attack_type = "Unknown Anomaly"
                        confidence = min(0.99, float(anomaly_score / 2.0))
                else:
                    is_malicious = 0
                    attack_type = "Normal"
                    confidence = float(binary_probs[0])
            except Exception as e:
                # Fallback on inference error
                print(f"Inference error in sniffer: {e}")
                is_malicious = 0
                attack_type = "Normal"
        else:
            # Dummy heuristics if models not loaded
            if dst_port in [21, 22] and packet_count > 100:
                is_malicious = 1
                attack_type = "Brute Force"
                confidence = 0.88
            elif packet_rate > 500:
                is_malicious = 1
                attack_type = "DoS"
                confidence = 0.94
            elif packet_count > 10 and dst_port < 1024 and syn_count == packet_count:
                is_malicious = 1
                attack_type = "Port Scan"
                confidence = 0.91
                
        severity = 0.0
        if is_malicious:
            # Generate severity score (0.0 to 1.0)
            if attack_type == "DoS":
                severity = min(1.0, 0.6 + packet_rate / 2000.0)
            elif attack_type == "Port Scan":
                severity = min(0.8, 0.3 + packet_count / 150.0)
            elif attack_type == "Brute Force":
                severity = min(0.9, 0.4 + duration / 60.0)
            else:
                severity = min(1.0, 0.5 + anomaly_score / 5.0)
                
            # Threat severity is also scaled by confidence
            severity = round(severity * confidence, 2)
            
        # Log to analyzed flows
        flow_entry = {
            "id": len(self.analyzed_flows) + 1,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": flow["proto"],
            "packet_count": packet_count,
            "byte_count": byte_count,
            "duration": round(duration, 3),
            "is_malicious": is_malicious,
            "attack_type": attack_type,
            "confidence": round(confidence, 2),
            "severity": severity,
            "anomaly_score": round(anomaly_score, 3),
            "features": features
        }
        
        self.analyzed_flows.append(flow_entry)
        if len(self.analyzed_flows) > 2000:
            self.analyzed_flows.pop(0) # Keep memory bound
            
        # If malicious, register alert
        if is_malicious:
            self.threat_count += 1
            alert_entry = {
                "id": len(self.alerts) + 1,
                "timestamp": flow_entry["timestamp"],
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "attack_type": attack_type,
                "severity": severity,
                "confidence": flow_entry["confidence"],
                "flow_id": flow_entry["id"],
                "status": "Blocked" if src_ip in self.auto_block_ips else "Detected"
            }
            self.alerts.append(alert_entry)
            if len(self.alerts) > 500:
                self.alerts.pop(0)
                
            # Log hourly stats
            hour = datetime.now().hour
            self.hourly_threats[hour] += 1
            
            # Apply auto-blocking settings if enabled
            if src_ip not in self.auto_block_ips and src_ip != "127.0.0.1" and not src_ip.startswith("192.168.1."):
                # Mock auto-block if configured (in Settings API)
                pass

    def evaluate_custom_pcap(self, filepath):
        """Analyzes a uploaded .pcap file and updates statistics"""
        if not SCAPY_AVAILABLE:
            # Mock PCAP processing if scapy is missing
            print("Scapy unavailable for PCAP parsing. Simulating PCAP parsing...")
            time.sleep(2.0)
            # Generate mock flows from PCAP
            pcap_alerts = []
            for i in range(12):
                self.packet_count += random.randint(100, 1000)
                # Randomly inject 3 threats in simulated PCAP
                is_threat = i in [3, 7, 10]
                src = "192.168.1.104" if not is_threat else "45.143.203.4"
                dst = "192.168.1.5"
                proto = "TCP"
                sport = random.randint(1024, 65535)
                dport = 80 if is_threat else 443
                
                flow = {
                    "start_time": time.time() - 5.0,
                    "last_time": time.time(),
                    "packet_count": random.randint(10, 1500),
                    "byte_count": random.randint(1000, 120000),
                    "syn_count": random.randint(1, 100),
                    "ack_count": random.randint(1, 100),
                    "fin_count": 0,
                    "src_port": sport,
                    "dst_port": dport,
                    "proto": proto
                }
                self._evaluate_flow(flow, src, dst)
            return len(self.alerts)
            
        try:
            from scapy.all import rdpcap
            print(f"Reading PCAP file: {filepath}")
            pkts = rdpcap(filepath)
            
            pcap_flows = {}
            for pkt in pkts:
                if not pkt.haslayer(IP):
                    continue
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                proto_num = pkt[IP].proto
                
                proto = "TCP"
                src_port = 0
                dst_port = 0
                flags = ""
                
                if pkt.haslayer(TCP):
                    proto = "TCP"
                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport
                    flags = str(pkt[TCP].flags)
                elif pkt.haslayer(UDP):
                    proto = "UDP"
                    src_port = pkt[UDP].sport
                    dst_port = pkt[UDP].dport
                elif pkt.haslayer(ICMP):
                    proto = "ICMP"
                    
                flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
                
                if flow_key not in pcap_flows:
                    pcap_flows[flow_key] = {
                        "start_time": float(pkt.time),
                        "last_time": float(pkt.time),
                        "packet_count": 0,
                        "byte_count": 0,
                        "syn_count": 0,
                        "ack_count": 0,
                        "fin_count": 0,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "proto": proto
                    }
                    
                flow = pcap_flows[flow_key]
                flow["last_time"] = float(pkt.time)
                flow["packet_count"] += 1
                flow["byte_count"] += len(pkt)
                if "S" in flags: flow["syn_count"] += 1
                if "A" in flags: flow["ack_count"] += 1
                if "F" in flags: flow["fin_count"] += 1
                
            self.packet_count += len(pkts)
            
            # Evaluate all flows found in the PCAP
            for key, flow in pcap_flows.items():
                self._evaluate_flow(flow, key[0], key[1])
                
            return len(self.alerts)
        except Exception as e:
            print(f"Error reading PCAP file: {e}")
            return 0
