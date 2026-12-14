{
 "name": "ppc64",
 "class": 64,
 "endian": "big",
 "machine": 21,
 "base": 268435456,
 "ehdr": 64,
 "phdr": 56,
 "width": 4,
 "insn": [
  {
   "hex": "38000004",
   "m": "li r0,4"
  },
  {
   "hex": "38600001",
   "m": "li r3,1"
  },
  {
   "hex": "3c800000",
   "m": "lis r4,HI",
   "slot": "A"
  },
  {
   "hex": "38840000",
   "m": "ori r4,LO"
  },
  {
   "hex": "38a00000",
   "m": "li r5,N",
   "slot": "N"
  },
  {
   "hex": "44000002",
   "m": "sc"
  },
  {
   "hex": "38000001",
   "m": "li r0,1"
  },
  {
   "hex": "38600000",
   "m": "li r3,0"
  },
  {
   "hex": "44000002",
   "m": "sc"
  }
 ]
}