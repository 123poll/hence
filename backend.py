#!/usr/bin/env python3
"""∴³ ELF64 通用封装：多机器类型共用，单 PT_LOAD，无 INTERP。"""
import struct
BASE=0x400000; EHDR=64; PHDR=56; ENTRY=EHDR+PHDR
EM_X86_64=62; EM_RISCV=243; EM_AARCH64=183

def elf64(machine,code,pool,scratch=1<<20,flags=7,code_len=None):
    filesz=ENTRY+len(code)+len(pool)
    e=bytearray(64)
    e[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
    if code_len is not None:
        struct.pack_into('<I',e,9,code_len); e[13:16]=b'H1\x00'
    struct.pack_into('<HHIQQQIHHHHHH',e,16,2,machine,1,BASE+ENTRY,EHDR,0,0,64,56,1,0,0,0)
    p=bytearray(56)
    struct.pack_into('<IIQQQQQQ',p,0,1,flags,0,BASE,BASE,filesz,filesz+scratch,0x1000)
    return bytes(e)+bytes(p)+code+pool

def code_len_of(data):
    import struct
    if data[13:16]==b'H1\x00': return struct.unpack_from('<I',data,9)[0]
    return None

def info(path):
    import subprocess
    return subprocess.run(['readelf','-h','-l',path],capture_output=True,text=True).stdout
