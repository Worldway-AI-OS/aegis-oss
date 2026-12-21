import copy
import unittest
from unittest.mock import patch
import json
import hashlib
from aegis_oss import evaluate, argument_digest

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.p = {'tools': {'lookup': {'action':'read','roles':['member']},
                            'update': {'action':'write','roles':['member']}}}
        self.c = {'actor':'user-1','tenant':'tenant-a','resource_tenant':'tenant-a','roles':['member']}
        self.r = {'id':'request-1','tool':'update','arguments':{'record':'example','value':1}}
        self.a = {'actor':'user-1','tenant':'tenant-a','request_id':'request-1','tool':'update',
                  'arguments_sha256':argument_digest(self.r['arguments']),'issued_at':100,'expires_at':200}

    def run_check(self, approval=None, now=150):
        return evaluate(self.p,self.c,self.r,now=now,approval=approval)

    def test_read(self):
        self.r['tool']='lookup'; self.assertTrue(self.run_check().allowed)
    def test_write_without_approval(self):
        self.assertEqual(self.run_check().reason,'approval_required')
    def test_write_with_approval(self):
        self.assertTrue(self.run_check(self.a).allowed)
    def test_unknown_tool(self):
        self.r['tool']='unlisted'; self.assertEqual(self.run_check().reason,'tool_not_allowed')
    def test_cross_tenant(self):
        self.c['resource_tenant']='tenant-b'; self.assertEqual(self.run_check(self.a).reason,'tenant_mismatch')
    def test_wrong_role(self):
        self.c['roles']=['guest']; self.assertEqual(self.run_check(self.a).reason,'role_not_allowed')
    def test_empty_roles(self):
        self.c['roles']=[]; self.assertFalse(self.run_check(self.a).allowed)
    def test_expiry_boundary(self):
        self.assertFalse(self.run_check(self.a,200).allowed)
    def test_future_approval(self):
        self.assertFalse(self.run_check(self.a,99).allowed)
    def test_ttl_cap(self):
        self.a['expires_at']=401; self.assertFalse(self.run_check(self.a).allowed)
    def test_changed_args(self):
        self.r['arguments']['value']=2; self.assertFalse(self.run_check(self.a).allowed)
    def test_changed_request_id(self):
        self.r['id']='request-2'; self.assertFalse(self.run_check(self.a).allowed)
    def test_wrong_actor(self):
        self.a['actor']='user-2'; self.assertFalse(self.run_check(self.a).allowed)
    def test_wrong_approval_tenant(self):
        self.a['tenant']='tenant-b'; self.assertFalse(self.run_check(self.a).allowed)
    def test_wrong_approval_tool(self):
        self.a['tool']='lookup'; self.assertFalse(self.run_check(self.a).allowed)
    def test_untrusted_action_override(self):
        self.r['action']='read'; self.assertFalse(self.run_check(self.a).allowed)
    def test_untrusted_tenant_override(self):
        self.r['tenant']='tenant-a'; self.assertFalse(self.run_check(self.a).allowed)
    def test_invalid_policy(self):
        self.p['tools']['update']['action']='execute'; self.assertFalse(self.run_check(self.a).allowed)
    def test_invalid_context(self):
        self.c['roles']='member'; self.assertFalse(self.run_check(self.a).allowed)
    def test_boolean_clock(self):
        self.assertFalse(self.run_check(self.a,True).allowed)
    def test_boolean_timestamp(self):
        self.a['issued_at']=True; self.assertFalse(self.run_check(self.a).allowed)
    def test_float_rejected(self):
        self.r['arguments']['value']=1.0; self.assertFalse(self.run_check(self.a).allowed)
    def test_oversize_rejected(self):
        self.r['arguments']['value']='a'*65536; self.assertFalse(self.run_check(self.a).allowed)
    def test_deep_rejected(self):
        value=[]
        for _ in range(40): value=[value]
        self.r['arguments']['value']=value; self.assertFalse(self.run_check(self.a).allowed)
    def test_digest_stable(self):
        self.assertEqual(argument_digest({'a':1,'b':2}),argument_digest({'b':2,'a':1}))
    def test_digest_distinguishes_types(self):
        self.assertNotEqual(argument_digest({'a':1}),argument_digest({'a':True}))
    def test_no_mutation(self):
        before=copy.deepcopy((self.p,self.c,self.r,self.a)); self.run_check(self.a)
        self.assertEqual(before,(self.p,self.c,self.r,self.a))
    def test_missing_context(self):
        del self.c['resource_tenant']; self.assertFalse(self.run_check(self.a).allowed)
    def test_null_request(self):
        self.assertFalse(evaluate(self.p,self.c,None,now=150).allowed)
    def test_empty_policy(self):
        self.p={'tools':{}}; self.assertFalse(self.run_check(self.a).allowed)
    def test_invalid_other_rule_fails_closed(self):
        self.p['tools']['other']={'action':'bad','roles':['member']}; self.assertFalse(self.run_check(self.a).allowed)
    def test_cyclic_arguments(self):
        self.r['arguments']['cycle']=self.r['arguments']; self.assertFalse(self.run_check(self.a).allowed)

    def test_shared_graph_rejected_before_serialization(self):
        value = ['x']
        for _ in range(26):
            value = [value, value]
        with patch('aegis_oss.policy.json.dumps', side_effect=AssertionError('serializer reached')):
            with self.assertRaises(ValueError):
                argument_digest({'v': value})

    def test_escaped_unicode_canonical_digest(self):
        value = {'key': ['\x00', '\x7f', 'é', '😀', '\n', '\t', '"', '\\', -123, True, None]}
        expected = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        self.assertEqual(argument_digest(value), hashlib.sha256(expected).hexdigest())

    def test_exact_argument_size_boundary(self):
        self.assertEqual(len(argument_digest({'v': 'a' * (65536 - 8)})), 64)
        with self.assertRaises(ValueError):
            argument_digest({'v': 'a' * (65536 - 7)})

    def test_oversized_unicode_rejected_before_serialization(self):
        with patch('aegis_oss.policy.json.dumps', side_effect=AssertionError('serializer reached')):
            with self.assertRaises(ValueError):
                argument_digest({'v': '😀' * 6000})

    def test_huge_integer_rejected_before_serialization(self):
        with patch('aegis_oss.policy.json.dumps', side_effect=AssertionError('serializer reached')):
            with self.assertRaises(ValueError):
                argument_digest({'v': 1 << 300000})

    def test_surrogate_pair_rejected(self):
        with self.assertRaises(ValueError):
            argument_digest({'v': '\ud83d\ude00'})
        self.assertEqual(len(argument_digest({'v': '\U0001f600'})), 64)

    def test_lone_surrogate_keys_and_values_rejected(self):
        for arguments in ({'\ud800': 1}, {'v': '\udfff'}, {'nested': [{'\ud800': None}]}):
            with self.subTest(arguments=repr(arguments)):
                with self.assertRaises(ValueError):
                    argument_digest(arguments)

    def test_surrogate_cannot_reuse_scalar_approval(self):
        self.r['arguments'] = {'v': '\U0001f600'}
        self.a['arguments_sha256'] = argument_digest(self.r['arguments'])
        self.assertTrue(self.run_check(self.a).allowed)
        self.r['arguments'] = {'v': '\ud83d\ude00'}
        self.assertFalse(self.run_check(self.a).allowed)

if __name__ == '__main__': unittest.main()
