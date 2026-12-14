#!/usr/bin/env python3
"""∴⁵ 描述驱动 VM 后端解释器：字节码格式完全由 targets/bc5.td 声明。"""
import sys,os,json
HERE=os.path.dirname(os.path.abspath(__file__))
def run(path,td=None):
    t=json.load(open(os.path.join(HERE,'targets','bc5.td'),encoding='utf-8')) if td is None else td
    data=open(path,'rb').read()
    ops={int(x['op'],16):x for x in t['insn']}
    w=t['width']; order='little' if t['endian']=='little' else 'big'
    p=0; out=bytearray()
    while p<len(data):
        op=data[p]; p+=1
        if op not in ops: raise RuntimeError('未知 opcode %02x @%d'%(op,p-1))
        it=ops[op]; m=it['m']
        if it.get('slot')=='N':
            n=int.from_bytes(data[p:p+w],order); p+=w
        if m=='PUSH_N': continue
        if m=='OUT':
            out+=data[p:p+n]; p+=n; break
    return bytes(out)
if __name__=='__main__':
    sys.stdout.buffer.write(run(sys.argv[1]))
