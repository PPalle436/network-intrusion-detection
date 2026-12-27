import unittest
from ids import detect
class TestIDS(unittest.TestCase):
    def test_normal_no_alerts(self):
        self.assertEqual(detect([{"src":"10.0.0.2","dst_port":443}]), [])
    def test_port_scan(self):
        a=detect([{"src":"10.0.0.9","dst_port":p} for p in range(1,40)])
        self.assertTrue(any("Port scan" in m for _,m in a))
    def test_brute_force(self):
        a=detect([{"src":"10.0.0.7","dst_port":22}]*25)
        self.assertTrue(any("Brute force" in m for _,m in a))
    def test_suspicious_port(self):
        a=detect([{"src":"10.0.0.5","dst_port":4444}])
        self.assertTrue(any("4444" in m for _,m in a))
if __name__=="__main__": unittest.main()
