"""Live packet capture with Scapy, feeds detect()."""
def capture(interface=None, count=0):
    from scapy.all import sniff, IP, TCP, UDP
    events=[]
    def handle(p):
        if IP in p and (TCP in p or UDP in p):
            events.append({"src": p[IP].src, "dst_port": (p[TCP] if TCP in p else p[UDP]).dport})
    sniff(iface=interface, prn=handle, count=count, store=False)
    return events
