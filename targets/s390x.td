{
 "name": "s390x",
 "class": 64,
 "endian": "big",
 "machine": 22,
 "base": 65536,
 "ehdr": 64,
 "phdr": 56,
 "width": 4,
 "insn": [
  {
   "hex": "a7080004",
   "m": "lhi r0,4"
  },
  {
   "hex": "a7190001",
   "m": "lhi r1,1"
  },
  {
   "hex": "a7280000",
   "m": "lhi r2,A",
   "slot": "A"
  },
  {
   "hex": "a7380000",
   "m": "lhi r3,N",
   "slot": "N"
  },
  {
   "hex": "0a000000",
   "m": "svc 0"
  },
  {
   "hex": "a7080001",
   "m": "lhi r0,1"
  },
  {
   "hex": "0a000000",
   "m": "svc 0"
  }
 ]
}