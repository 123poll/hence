#!/usr/bin/env python3
"""∴⁴ 后端：IA32 (x86-32) ELF32 + int 0x80 ABI + 自写解码器。"""
import struct
BASE=0x08048000; EHDR=52; PHDR=32; ENTRY=EHDR+PHDR

def elf32(code,pool,scratch=1<<20):
    fs=ENTRY+len(code)+len(pool)
    e=bytearray(52)
    e[0:16]=b'\x7fELF\x01\x01\x01\x00'+b'\x00'*8
    struct.pack_into('<HHIIIIIHHHHHH',e,16,2,3,1,BASE+ENTRY,EHDR,0,0,EHDR,PHDR,1,0,0,0)
    p=bytearray(PHDR)
    struct.pack_into('<IIIIIIII',p,0,1,0,BASE,BASE,fs,fs+scratch,7,0x1000)
    return bytes(e)+bytes(p)+code+pool

def emit(static_out):
    n=len(static_out); c=bytearray()
    # 绝对地址：32 位无 rip-relative，pool 地址编译期固定
    addr=BASE+ENTRY+34   # code 固定 39 字节
    c+=b'\xb8\x04\x00\x00\x00'                 # mov eax,4
    c+=b'\xbb\x01\x00\x00\x00'                 # mov ebx,1
    c+=b'\xb9'+struct.pack('<I',addr)          # mov ecx,addr
    c+=b'\xba'+struct.pack('<I',n)             # mov edx,n
    c+=b'\xcd\x80'                             # int 0x80
    c+=b'\xb8\x01\x00\x00\x00'                 # mov eax,1
    c+=b'\xbb\x00\x00\x00\x00'                 # mov ebx,0
    c+=b'\xcd\x80'                             # int 0x80
    assert len(c)==34
    return elf32(bytes(c),static_out,),bytes(c),10

def dis(code):
    out=[];i=0
    while i<len(code):
        b=code[i]; t='?'; L=1
        if 0xB8<=b<=0xBF:
            v=struct.unpack_from('<I',code,i+1)[0];L=5
            t='mov %s,0x%x'%(('eax','ecx','edx','ebx','esp','ebp','esi','edi')[b-0xB8],v)
        elif b==0xCD and code[i+1]==0x80: t='int 0x80';L=2
        elif b==0xC3: t='ret'
        out.append('%04x: %-12s %s'%(i,code[i:i+L].hex(),t)); i+=L
    return out
