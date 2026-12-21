from aegis_oss import evaluate, argument_digest

policy={'tools':{'read_note':{'action':'read','roles':['member']},'edit_note':{'action':'write','roles':['member']}}}
context={'actor':'demo-user','tenant':'demo-a','resource_tenant':'demo-a','roles':['member']}
request={'id':'demo-request','tool':'edit_note','arguments':{'note':'synthetic example'}}
print('Without approval:', evaluate(policy,context,request,now=100))
# Synthetic approval for demonstration only. Never mint approvals from model input.
approval={'actor':'demo-user','tenant':'demo-a','request_id':'demo-request','tool':'edit_note',
          'arguments_sha256':argument_digest(request['arguments']),'issued_at':90,'expires_at':120}
print('With simulated trusted approval:',evaluate(policy,context,request,now=100,approval=approval))
print('Cross-tenant:',evaluate(policy,{**context,'resource_tenant':'demo-b'},request,now=100,approval=approval))
