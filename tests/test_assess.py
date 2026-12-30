import unittest
from src.assess import assess_inventory, markdown_report

class AssessmentTests(unittest.TestCase):
    def test_detects_public_access(self):
        findings=assess_inventory({"resources":[{"resource_id":"test-storage","public_access":True}]})
        self.assertTrue(any(f["rule_id"]=="CLOUD-001" for f in findings))
    def test_detects_multiple_gaps(self):
        findings=assess_inventory({"resources":[{"resource_id":"test-vm","encryption_at_rest":False,"logging_enabled":False,"admin_port_exposed":True,"least_privilege":False}]})
        self.assertEqual(len(findings),4)
    def test_secure_resource_has_no_findings(self):
        findings=assess_inventory({"resources":[{"resource_id":"secure","public_access":False,"encryption_at_rest":True,"logging_enabled":True,"admin_port_exposed":False,"least_privilege":True}]})
        self.assertEqual(findings,[])
    def test_invalid_inventory_rejected(self):
        with self.assertRaises(ValueError): assess_inventory({"resources":"invalid"})
    def test_report_contains_limitation(self):
        report=markdown_report([])
        self.assertIn("Limitations",report)

if __name__=="__main__": unittest.main()
