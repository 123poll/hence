{
 "name": "mips32",
 "endian": "little",
 "machine": 8,
 "base": 4194304,
 "ehdr": 52,
 "phdr": 32,
 "width": 4,
 "insn": [
  {
   "hex": "24020004",
   "m": "li v0,4"
  },
  {
   "hex": "24050001",
   "m": "li a1,1"
  },
  {
   "hex": "3c060000",
   "m": "lui a2,HI"
  },
  {
   "hex": "24c60000",
   "m": "ori a2,LO",
   "slot": "A"
  },
  {
   "hex": "24070000",
   "m": "li a3,N",
   "slot": "N"
  },
  {
   "hex": "0000000c",
   "m": "syscall"
  },
  {
   "hex": "24020001",
   "m": "li v0,1"
  },
  {
   "hex": "24040000",
   "m": "li a0,0"
  },
  {
   "hex": "0000000c",
   "m": "syscall"
  }
 ],
 "class": 32
}