#!/usr/bin/env python3
"""TEST ONLY. Extract mock EVD1 field-record PDUs from Ethernet/IPv4/UDP PCAP.
This is NOT a dissector for the user's original protocol. It illustrates the
extractor ABI with multiple raw PDU field records per UDP payload. No proof
or cryptographic material is present in this mock PCAP. Replace it in production.
The fixture is intentionally narrow: no VLAN, fragments, TCP, pcapng or padding.
"""
import struct,sys
def read_exact(f,n):
    b=f.read(n)
    if len(b)!=n: raise ValueError("truncated")
    return b
def main():
    if len(sys.argv)!=2: raise ValueError("one PCAP file required")
    with open(sys.argv[1],"rb") as f:
        h=read_exact(f,24)
        if h[:4]!=b"\xd4\xc3\xb2\xa1" or struct.unpack_from("<I",h,20)[0]!=1: raise ValueError("fixture PCAP required")
        while (rec:=f.read(16)):
            if len(rec)!=16: raise ValueError("record")
            _,_,incl,orig=struct.unpack("<IIII",rec)
            if not 42<=incl<=65535 or orig!=incl:raise ValueError("capture truncated or too large")
            p=read_exact(f,incl)
            if p[12:14]!=b"\x08\x00" or p[14]!=0x45 or p[23]!=17 or (int.from_bytes(p[20:22],"big")&0x3fff):raise ValueError("not fixture IPv4 UDP")
            if int.from_bytes(p[16:18],"big")!=len(p)-14 or int.from_bytes(p[38:40],"big")!=len(p)-34:raise ValueError("length mismatch")
            sys.stdout.buffer.write(p[42:])
if __name__=="__main__":
    try:main()
    except Exception as e:print(e,file=sys.stderr);sys.exit(1)
