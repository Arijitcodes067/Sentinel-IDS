"""Build a synthetic Wireshark-readable recording without sending any packets."""
import json
import math
import random
from scapy.all import Ether, IP, UDP, TCP, ICMP, PcapWriter
from sensor import DOCS, replay


def generate(path):
    rng = random.Random(43)
    link = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
    with PcapWriter(str(path)) as out:
        for t in range(90):
            count = int(46 + 12*math.sin(t/4) + 7*math.cos(t/2) + rng.randint(-10, 10))
            for i in range(count + 60):
                src, dst = f'192.0.2.{rng.randint(1, 18)}', '198.51.100.8'
                if i < count:
                    layer = rng.choices([TCP(flags='A', dport=443), UDP(dport=443),
                                         ICMP(type=0), IP(proto=47)], [63, 26, 8, 3])[0]
                elif t in (33, 73) and i-count < 20:
                    src, layer = '203.0.113.42', TCP(flags='S', dport=1000+i)
                elif t in (43, 83) and i-count < 30:
                    src, layer = '192.0.2.22', UDP(dport=53)
                elif t == 53:
                    src, layer = '203.0.113.17', ICMP()
                elif t == 63 and i-count < 12:
                    src, layer = '203.0.113.91', TCP(flags='S', dport=22)
                else:
                    break
                p = link/IP(src=src, dst=dst)/layer/bytes(rng.randint(32, 700))
                p.time = 1700000000 + t + i/200
                out.write(p)


if __name__ == '__main__':
    generate('sample.pcap')
    (DOCS/'demo.json').write_text(json.dumps(list(replay('sample.pcap')), separators=(',', ':')))
