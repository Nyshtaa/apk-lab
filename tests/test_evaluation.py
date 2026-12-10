import unittest
from app.evaluation import evaluate
class Test(unittest.TestCase):
 def test_metrics(self):
  cases=[{'id':'a','positive':True,'cwe':'CWE-1'},{'id':'b','positive':False,'cwe':'CWE-1'}]
  r=evaluate(cases,{'x':{'a':'detected','b':'not_detected'},'y':{'a':'not_detected','b':'detected'}},{'x':'ok','y':'ok','z':'error'})
  self.assertEqual(r['metrics'][0]['f1'],1);self.assertEqual(r['metrics'][1]['f1'],0);self.assertEqual(r['pairs'][0]['jaccard'],0)
 def test_pending(self):
  self.assertIsNone(evaluate([{'id':'a','positive':True,'cwe':'CWE-1'}],{}, {'x':'ok'})['metrics'][0]['recall'])
if __name__=='__main__':unittest.main()
