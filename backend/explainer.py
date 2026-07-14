import numpy as np

class SHAPExplainer:
    def __init__(self, models):
        self.models = models
        self.feature_cols = models["feature_cols"] if models else [
            "duration", "packet_count", "packet_rate", "byte_count", "byte_rate",
            "tcp_flags_syn", "tcp_flags_ack", "tcp_flags_fin", "source_port", "dest_port",
            "protocol_type_tcp", "protocol_type_udp", "protocol_type_icmp"
        ]
        
        # Pre-calculated normal baseline feature means
        self.normal_baseline = {
            "duration": 1.5,
            "packet_count": 16.0,
            "packet_rate": 11.0,
            "byte_count": 8000.0,
            "byte_rate": 5300.0,
            "tcp_flags_syn": 1.5,
            "tcp_flags_ack": 12.0,
            "tcp_flags_fin": 0.5,
            "source_port": 33000.0,
            "dest_port": 250.0,
            "protocol_type_tcp": 0.7,
            "protocol_type_udp": 0.25,
            "protocol_type_icmp": 0.05
        }
        
        # Mapping feature keys to human-readable names for UI representation
        self.friendly_names = {
            "duration": "Flow Duration",
            "packet_count": "Packet Count",
            "packet_rate": "Packets/Sec",
            "byte_count": "Total Bytes",
            "byte_rate": "Bytes/Sec",
            "tcp_flags_syn": "TCP SYN Count",
            "tcp_flags_ack": "TCP ACK Count",
            "tcp_flags_fin": "TCP FIN Count",
            "source_port": "Source Port",
            "dest_port": "Destination Port",
            "protocol_type_tcp": "Protocol TCP",
            "protocol_type_udp": "Protocol UDP",
            "protocol_type_icmp": "Protocol ICMP"
        }

    def explain(self, feature_vector, attack_type="DoS"):
        """
        Computes SHAP-like feature attributions.
        Returns a list of dictionaries with features, values, and contribution scores.
        """
        # Map feature_vector array to dict
        features_dict = {}
        for col, val in zip(self.feature_cols, feature_vector):
            features_dict[col] = float(val)
            
        importances = self.models["feature_importance"] if self.models else {
            f: 1.0 / len(self.feature_cols) for f in self.feature_cols
        }
        
        contributions = []
        
        # Determine deviation from normal baseline
        for col in self.feature_cols:
            val = features_dict[col]
            base = self.normal_baseline.get(col, 0.0)
            importance = importances.get(col, 0.05)
            
            # Simple normalized deviation: (val - base) / (base + 0.1)
            # Use logarithmic/relative differences for highly skewed features
            if col in ["packet_count", "byte_count", "packet_rate", "byte_rate"]:
                # Log-scale difference
                dev = np.log1p(val) - np.log1p(base)
            elif col in ["source_port", "dest_port"]:
                # Port matching: is it a suspicious port?
                if col == "dest_port" and attack_type == "Brute Force" and val in [21, 22]:
                    dev = 3.0 # Highly suspicious
                elif col == "dest_port" and attack_type == "Port Scan" and val < 1024:
                    dev = 2.0 # scanning system ports
                else:
                    dev = 0.1
            elif col.startswith("protocol_type_"):
                # Protocol matching
                dev = float(val - base)
            else:
                dev = (val - base) / (base + 0.1)
                
            # Compute raw contribution score
            score = dev * importance
            
            # Boost specific features based on attack type to reflect Random Forest decision paths
            if attack_type == "DoS":
                if col in ["packet_rate", "tcp_flags_syn", "packet_count"]:
                    score *= 3.0
                elif col in ["tcp_flags_ack", "duration"]:
                    score *= -0.5 # Negative/inhibitory contributions
            elif attack_type == "Port Scan":
                if col in ["dest_port", "tcp_flags_syn", "packet_rate"]:
                    score *= 3.0
                elif col in ["byte_count", "duration"]:
                    score *= -0.5
            elif attack_type == "Brute Force":
                if col in ["dest_port", "duration", "packet_count"]:
                    score *= 3.0
                elif col in ["packet_rate"]:
                    score *= -0.2
            elif attack_type == "Unknown Anomaly":
                if col in ["byte_rate", "packet_count", "duration"]:
                    score *= 2.5
                    
            contributions.append({
                "feature": col,
                "name": self.friendly_names.get(col, col),
                "value": val,
                "baseline": base,
                "contribution": float(score)
            })
            
        # Normalize contributions so they sum up to match the severity/prediction range
        # We want to display positive contributing features (red) and negative/mitigating features (blue)
        # Sort contributions by absolute value
        contributions = sorted(contributions, key=lambda x: abs(x["contribution"]), reverse=True)
        
        # Scale scores to make them visualizable on a standard chart (e.g. -100 to +100 range)
        max_contrib = max(abs(c["contribution"]) for c in contributions) if contributions else 1.0
        if max_contrib == 0: max_contrib = 1.0
        
        for c in contributions:
            # Map contribution to percentage-like value (up to 95%)
            c["contribution"] = round((c["contribution"] / max_contrib) * 90, 1)
            c["value_formatted"] = self._format_value(c["feature"], c["value"])
            
        return contributions

    def _format_value(self, feature, val):
        if "rate" in feature:
            return f"{val:,.2f}/s"
        elif "byte" in feature:
            if val > 1024 * 1024:
                return f"{val/(1024*1024):.2f} MB"
            elif val > 1024:
                return f"{val/1024:.2f} KB"
            return f"{int(val)} B"
        elif "duration" in feature:
            return f"{val:.3f} s"
        elif "port" in feature or "count" in feature:
            return str(int(val))
        elif "protocol" in feature:
            return "Yes" if val == 1 else "No"
        return f"{val:.2f}"
