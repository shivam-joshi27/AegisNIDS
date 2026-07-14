import os
import pickle
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPRegressor
from sklearn.metrics import classification_report, confusion_matrix

def generate_synthetic_data(num_samples=10000):
    np.random.seed(42)
    
    # Target counts
    n_normal = int(num_samples * 0.6)
    n_dos = int(num_samples * 0.15)
    n_portscan = int(num_samples * 0.15)
    n_bruteforce = int(num_samples * 0.10)
    
    data = []
    
    # Feature columns:
    # duration, packet_count, packet_rate, byte_count, byte_rate,
    # tcp_flags_syn, tcp_flags_ack, tcp_flags_fin, source_port, dest_port,
    # protocol_type_tcp, protocol_type_udp, protocol_type_icmp
    
    # 1. Normal Traffic (Label: 0, Attack_Type: "Normal")
    for _ in range(n_normal):
        duration = np.random.exponential(scale=1.5) + 0.01
        packet_count = int(np.random.poisson(lam=15) + 1)
        byte_count = int(packet_count * np.random.normal(loc=500, scale=150) + 64)
        if byte_count < 64: byte_count = 64
        packet_rate = packet_count / duration
        byte_rate = byte_count / duration
        
        # Normal flag distributions
        syn_count = np.random.randint(1, 3)
        ack_count = max(0, packet_count - syn_count - np.random.randint(0, 3))
        fin_count = np.random.randint(0, 2)
        
        source_port = np.random.randint(1024, 65536)
        dest_port = np.random.choice([80, 443, 53, 123, 8080], p=[0.3, 0.4, 0.2, 0.05, 0.05])
        
        proto = np.random.choice(["TCP", "UDP", "ICMP"], p=[0.7, 0.25, 0.05])
        is_tcp = 1 if proto == "TCP" else 0
        is_udp = 1 if proto == "UDP" else 0
        is_icmp = 1 if proto == "ICMP" else 0
        
        data.append([
            duration, packet_count, packet_rate, byte_count, byte_rate,
            syn_count, ack_count, fin_count, source_port, dest_port,
            is_tcp, is_udp, is_icmp,
            0, "Normal"
        ])
        
    # 2. DoS Attack Traffic (Label: 1, Attack_Type: "DoS")
    for _ in range(n_dos):
        duration = np.random.uniform(0.1, 2.0)
        packet_count = int(np.random.uniform(500, 3000))
        byte_count = int(packet_count * np.random.uniform(40, 100)) # Small packet sizes typical of SYN floods
        packet_rate = packet_count / duration
        byte_rate = byte_count / duration
        
        syn_count = int(packet_count * np.random.uniform(0.8, 1.0)) # SYN Flood
        ack_count = np.random.randint(0, 20)
        fin_count = 0
        
        source_port = np.random.randint(1024, 65536)
        dest_port = np.random.choice([80, 443])
        
        is_tcp = 1
        is_udp = 0
        is_icmp = 0
        
        data.append([
            duration, packet_count, packet_rate, byte_count, byte_rate,
            syn_count, ack_count, fin_count, source_port, dest_port,
            is_tcp, is_udp, is_icmp,
            1, "DoS"
        ])

    # 3. Port Scan Traffic (Label: 1, Attack_Type: "Port Scan")
    for _ in range(n_portscan):
        duration = np.random.uniform(0.05, 0.5)
        packet_count = np.random.randint(10, 50)
        byte_count = packet_count * 40 # Tiny probing packets
        packet_rate = packet_count / duration
        byte_rate = byte_count / duration
        
        syn_count = packet_count # probing
        ack_count = 0
        fin_count = 0
        
        source_port = np.random.randint(1024, 65536)
        dest_port = np.random.randint(1, 1024) # Scans lower ports
        
        is_tcp = np.random.choice([1, 0], p=[0.9, 0.1])
        is_udp = 1 - is_tcp
        is_icmp = 0
        
        data.append([
            duration, packet_count, packet_rate, byte_count, byte_rate,
            syn_count, ack_count, fin_count, source_port, dest_port,
            is_tcp, is_udp, is_icmp,
            1, "Port Scan"
        ])

    # 4. Brute Force Traffic (Label: 1, Attack_Type: "Brute Force")
    for _ in range(n_bruteforce):
        duration = np.random.uniform(5.0, 30.0) # Long attempts
        packet_count = np.random.randint(100, 800)
        byte_count = packet_count * np.random.uniform(100, 250)
        packet_rate = packet_count / duration
        byte_rate = byte_count / duration
        
        syn_count = np.random.randint(10, 30)
        ack_count = packet_count - syn_count - np.random.randint(0, 10)
        fin_count = np.random.randint(5, 15)
        
        source_port = np.random.randint(1024, 65536)
        dest_port = np.random.choice([22, 21]) # SSH / FTP
        
        is_tcp = 1
        is_udp = 0
        is_icmp = 0
        
        data.append([
            duration, packet_count, packet_rate, byte_count, byte_rate,
            syn_count, ack_count, fin_count, source_port, dest_port,
            is_tcp, is_udp, is_icmp,
            1, "Brute Force"
        ])
        
    columns = [
        "duration", "packet_count", "packet_rate", "byte_count", "byte_rate",
        "tcp_flags_syn", "tcp_flags_ack", "tcp_flags_fin", "source_port", "dest_port",
        "protocol_type_tcp", "protocol_type_udp", "protocol_type_icmp",
        "label", "attack_type"
    ]
    df = pd.DataFrame(data, columns=columns)
    # Shuffle
    df = df.sample(frac=1).reset_index(drop=True)
    return df

def train_and_save_models():
    print("Generating synthetic dataset...")
    df = generate_synthetic_data()
    
    feature_cols = [
        "duration", "packet_count", "packet_rate", "byte_count", "byte_rate",
        "tcp_flags_syn", "tcp_flags_ack", "tcp_flags_fin", "source_port", "dest_port",
        "protocol_type_tcp", "protocol_type_udp", "protocol_type_icmp"
    ]
    
    X = df[feature_cols]
    y_binary = df["label"]
    y_multiclass = df["attack_type"]
    
    print("Splitting and scaling dataset...")
    X_train, X_test, y_bin_train, y_bin_test = train_test_split(X, y_binary, test_size=0.2, random_state=42)
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # 1. Train Binary Random Forest
    print("Training Binary Classifier (Normal vs Malicious)...")
    binary_rf = RandomForestClassifier(n_estimators=50, random_state=42, max_depth=12)
    binary_rf.fit(X_train_scaled, y_bin_train)
    
    y_bin_pred = binary_rf.predict(X_test_scaled)
    print("\nBinary Classification Report:")
    print(classification_report(y_bin_test, y_bin_pred))
    bin_conf_matrix = confusion_matrix(y_bin_test, y_bin_pred).tolist()
    
    # 2. Train Multi-class Random Forest (only on malicious traffic data)
    print("Training Attack Classifier...")
    malicious_df = df[df["label"] == 1]
    X_mal = malicious_df[feature_cols]
    y_mal = malicious_df["attack_type"]
    
    # Split
    X_mal_train, X_mal_test, y_mal_train, y_mal_test = train_test_split(X_mal, y_mal, test_size=0.2, random_state=42)
    
    scaler_mal = StandardScaler()
    X_mal_train_scaled = scaler_mal.fit_transform(X_mal_train)
    X_mal_test_scaled = scaler_mal.transform(X_mal_test)
    
    attack_rf = RandomForestClassifier(n_estimators=50, random_state=42, max_depth=12)
    attack_rf.fit(X_mal_train_scaled, y_mal_train)
    
    y_mal_pred = attack_rf.predict(X_mal_test_scaled)
    print("\nAttack Classification Report:")
    print(classification_report(y_mal_test, y_mal_pred))
    attack_conf_matrix = confusion_matrix(y_mal_test, y_mal_pred).tolist()
    attack_classes = attack_rf.classes_.tolist() # e.g. ["Brute Force", "DoS", "Port Scan"]
    
    # 3. Train MLP Autoencoder (trained only on normal traffic)
    print("Training Autoencoder for Anomaly Detection (on Normal Traffic only)...")
    normal_df = df[df["label"] == 0]
    X_norm = normal_df[feature_cols]
    
    scaler_norm = StandardScaler()
    X_norm_scaled = scaler_norm.fit_transform(X_norm)
    
    # Architecture: 13 features -> 8 hidden -> 4 bottle -> 8 hidden -> 13 features
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(8, 4, 8),
        activation="relu",
        solver="adam",
        max_iter=150,
        random_state=42,
        early_stopping=True
    )
    autoencoder.fit(X_norm_scaled, X_norm_scaled)
    
    # Determine reconstruction error threshold (e.g. 95th percentile of normal training errors)
    norm_preds = autoencoder.predict(X_norm_scaled)
    reconstruction_errors = np.mean((X_norm_scaled - norm_preds) ** 2, axis=1)
    threshold = float(np.percentile(reconstruction_errors, 95))
    print(f"Autoencoder Normal Anomaly Threshold: {threshold:.5f}")
    
    # Feature importances for Binary Random Forest
    importances = binary_rf.feature_importances_.tolist()
    feature_importance_dict = {feat: float(imp) for feat, imp in zip(feature_cols, importances)}
    
    # Prepare directories
    os.makedirs("models", exist_ok=True)
    
    # Save the models & utilities
    model_data = {
        "binary_rf": binary_rf,
        "attack_rf": attack_rf,
        "autoencoder": autoencoder,
        "scaler": scaler,
        "scaler_mal": scaler_mal,
        "scaler_norm": scaler_norm,
        "anomaly_threshold": threshold,
        "feature_importance": feature_importance_dict,
        "binary_conf": bin_conf_matrix,
        "attack_conf": attack_conf_matrix,
        "attack_classes": attack_classes,
        "feature_cols": feature_cols
    }
    
    model_path = os.path.join("models", "nids_models.pkl")
    with open(model_path, "wb") as f:
        pickle.dump(model_data, f)
        
    print(f"\nAll models saved successfully to '{model_path}'!")

if __name__ == "__main__":
    train_and_save_models()
