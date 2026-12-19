#!/usr/bin/env python3
"""Production smoke test verifies that test clock/crash hooks are disabled."""
import os,pathlib,tempfile,subprocess as sp
b=str(pathlib.Path(__file__).with_name("evidence").resolve())
with tempfile.TemporaryDirectory() as t:
 p=pathlib.Path(t);m=p/'map';m.write_text(''.join(f"B{i}\n" for i in range(1,9)))
 env=dict(os.environ,EVD_TEST_NOW='1',EVD_TEST_CRASH='head')
 def c(*a):return sp.check_output([b,*map(str,a)],stderr=sp.STDOUT,env=env)
 c('keygen',p/'sk',p/'pk');c('init-a',p/'A',p/'sk',m)
 for x in ('date','x','y','z','label'):(p/x).write_bytes(x.encode())
 obs=c('encode',1,*[p/x for x in ('date','x','y','z','label')]);(p/'obs').write_bytes(obs)
 c('ingest',p/'A',p/'sk',m,p/'obs')
 out=c('verify',p/'A',p/'pk',m,1,3,p/'obs','full','source-complete',1)
 assert b'exact=1' in out
 s=c('status',p/'A',p/'pk',m).decode().splitlines()
 assert all(int(x.split()[1])>1 for x in s[1:])
 print('OK: binaire production sans hooks, keygen + encode + ingest + verify (horloge réelle)')
