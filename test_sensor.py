import unittest
from scapy.all import IP, TCP, UDP, ICMP
from sensor import Detector


class SensorTest(unittest.TestCase):
    def setUp(self):
        self.sensor = Detector()
        self.ip = IP(src='192.0.2.9', dst='198.51.100.6')

    def test_scan_boundary_and_reset(self):
        for i in range(12):
            self.sensor.add(self.ip/TCP(dport=i, flags='S'))
        self.assertEqual(self.sensor.finish()['alerts'][0][1], 'Port scan suspected')
        self.assertEqual(self.sensor.finish()['alerts'], [])

    def test_ack(self):
        for i in range(20):
            self.sensor.add(self.ip/TCP(dport=i, flags='SA'))
        self.assertFalse(self.sensor.finish()['alerts'])

    def test_rules(self):
        for layer, count, name in [(ICMP(),30,'ICMP flood suspected'),
                                   (TCP(dport=22),8,'Repeated access attempts'),
                                   (UDP(dport=53),25,'DNS traffic spike'),
                                   (TCP(dport=443),50,'SYN burst')]:
            for _ in range(count):
                self.sensor.add(self.ip/layer)
            self.assertEqual(self.sensor.finish()['alerts'][0][1], name)

    def test_model(self):
        for _ in range(30):
            self.sensor.add(self.ip/UDP())
            self.sensor.finish()
        self.assertIsNotNone(self.sensor.model)
        self.assertFalse(self.sensor.finish()['alerts'])
