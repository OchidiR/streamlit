from scapy.all import ARP, Ether, srp, conf
import socket
import ipaddress

# Load pre-trained model once
def get_model():
    with open("threat_model.pkl", "rb") as f:
        return pickle.load(f)

def get_default_gateway_ip():
    return conf.route.route("0.0.0.0")[2]

def get_subnet():
    try:
        gateway_ip = get_default_gateway_ip()
        subnet = ipaddress.IPv4Network(gateway_ip + '/24', strict=False)
        return str(subnet)
    except Exception as e:
        return "192.168.1.1/24"  # fallback

def scan_network():
    target_ip = get_subnet()
    arp = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ip)
    ans, _ = srp(arp, timeout=2, verbose=0)

    result = []
    for _, received in ans:
        try:
            host = socket.gethostbyaddr(received.psrc)[0]
        except:
            host = "Unknown"

        result.append({
            "IP": received.psrc,
            "MAC": received.hwsrc,
            "Host": host,
            "packet_length": len(received),
            "src_port": 1234,  # Placeholder, simulated
            "dst_port": 80      # Placeholder, simulated
        })
    return result

# Simulate feature extraction per device (can be modified to capture live traffic features)
def extract_features(devices):
    data = []
    for device in devices:
        features = {
            "ip": device["ip"],
            "mac": device["mac"],
            "packet_length":  random.randint(60, 1500),  # Simulate packet size
            "src_port":       random.choice([80, 443, 22, 8080, 53]),
            "dst_port":       random.choice([80, 443, 21, 3306, 53])
        }
        data.append(features)
    return pd.DataFrame(data)

# Predict threats using the model
def predict_threats(model, df):
    features = df[["packet_length", "src_port", "dst_port"]]
    predictions = model.predict(features)
    df["threat_detected"] = predictions
    return df

__all__ = ["scan_network", "extract_features", "predict_threats", "get_model"]
