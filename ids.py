
from scapy.all import *
syn_count  = {}
print ("IDS started .... listening")
def detect(p):
    if p.haslayer(TCP):
        if p[TCP].flags == "S" :
            src_ip = p[IP].src
            if src_ip not in syn_count:
                syn_count[src_ip] = 0
            syn_count[src_ip] += 1
            print (f"[INFO] SYN packet from {src_ip}")
            if syn_count[src_ip] > 10:
                print (f"ALERT ! Possible Syn Flood Attack from {src_ip}")
                with open("alerts.log", "a") as f:
                    f.write(f"SYN attack detected from {src_ip}\n")
sniff(filter="tcp", prn=detect,  store=0)

