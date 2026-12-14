#!/usr/bin/env python3
"""∴⁴ 内容寻址编译缓存：相同 (源码, 目标, 优化, 规则, 工具链) → 直接复用产物。
键不含时间戳，故跨进程/跨构建确定性；缓存命中时不做词法/CTFE/编码。"""
import os,hashlib,json,time
ROOT=os.environ.get('HENCE4_CACHE','/tmp/hence4-cache')
TOOLCHAIN='hence4/1.0'

def key(src,target='x64',level=2,flags=()):
    d=dict(toolchain=TOOLCHAIN,src=hashlib.sha256(src.encode('utf-8')).hexdigest(),
           target=target,level=level,flags=sorted(flags))
    return hashlib.sha256(json.dumps(d,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def get(k):
    p=os.path.join(ROOT,k+'.json')
    if not os.path.exists(p): return None
    try:
        d=json.load(open(p,encoding='utf-8'))
        b=open(os.path.join(ROOT,k+'.bin'),'rb').read()
        return d,b
    except Exception: return None

def put(k,elf,stats):
    os.makedirs(ROOT,exist_ok=True)
    d=dict(key=k,toolchain=TOOLCHAIN,**stats)
    open(os.path.join(ROOT,k+'.json'),'w',encoding='utf-8').write(json.dumps(d,ensure_ascii=False,sort_keys=True))
    open(os.path.join(ROOT,k+'.bin'),'wb').write(elf)

def clear():
    import glob
    n=0
    for f in glob.glob(os.path.join(ROOT,'*')):
        try: os.remove(f); n+=1
        except Exception: pass
    return n
