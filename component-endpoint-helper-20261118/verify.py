"""Compare a specific address-input helper in independent artifacts; static file reads only."""
import csv
import hashlib
import json
import lzma
import re
import struct
from pathlib import Path
out=Path(__file__).resolve().parent
root=out.parent
digest=lambda b:hashlib.sha256(b).hexdigest()
u32=lambda b,i:struct.unpack_from("<I",b,i)[0]
def load(name):
    return json.loads((root/name).read_text(encoding="utf-8-sig"))
def read_block(folder,section):
    with (root/folder/"memory-map.csv").open(encoding="utf-8-sig",newline="") as f:
        row,=[x for x in csv.DictReader(f) if x["section"]==section]
    b=(root/folder/row["artifact"]).read_bytes()
    assert digest(b)==row["sha256"]
    return int(row["start"],16),b
def bounds(raw,entry):
    pe=u32(raw,60)
    opt=pe+24
    base=struct.unpack_from("<Q",raw,opt+24)[0]
    er,n=struct.unpack_from("<II",raw,opt+136)
    sec=opt+struct.unpack_from("<H",raw,pe+20)[0]
    sections=struct.unpack_from("<H",raw,pe+6)[0]
    positions=[]
    for i in range(sections):
        start,size,p=struct.unpack_from("<III",raw,sec+40*i+12)
        if start<=er and er+n<=start+size:
            positions.append(p+er-start)
    first,=positions
    hits=[]
    for p in range(first,first+n-11,12):
        a,z,u=struct.unpack_from("<III",raw,p)
        if a+base==entry:
            hits.append(dict(raw_pdata_offset=hex(p),range_bytes=z-a,record_hex=raw[p:p+12].hex()))
    return hits
def calls(blob,base,target):
    return [dict(opcode_va=hex(base+m.start()),decoded_offset=hex(m.start()),bytes=blob[m.start():m.start()+5].hex())
            for m in re.finditer(b"\xe8",blob) if m.start()+5<=len(blob) and
            base+m.start()+5+struct.unpack_from("<i",blob,m.start()+1)[0]==target]
pair=load("component-build-comparison-20261118/evidence.json")
projects=[("launcher","launcher-static-20261111",".TV}"),("disk","core-static-20261111",".y$@")]
launcher=load("launcher-static-20261111/stream-evidence.json")
originals={"launcher":(Path(launcher["source"]),launcher["source_sha256"]),
    "disk":(Path("C:/Alpha_Enhanced/Alpha_Enhanced.dll"),pair["current_disk_sha256"]),
    "project":(root/"dll-20261107/evidence/imported-Alpha_Enhanced.dll",pair["project_filebytes_sha256"])}
images={}
for key,(path,h) in originals.items():
    images[key]=path.read_bytes()
    assert digest(images[key])==h
sections={key:[(".text",*read_block(folder,".text")),(extra,*read_block(folder,extra))] for key,folder,extra in projects}
stream,=[x for x in pair["streams"] if x["section"]==".text"]
p=int(stream["compressed_offset"],16)
n=stream["compressed_bytes"]
dec=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=[dict(id=lzma.FILTER_LZMA1,dict_size=67108864,lc=3,lp=0,pb=2)])
old=dec.decompress(images["project"][p:p+n],max_length=stream["output_bytes"]+1)
assert dec.eof and not dec.unused_data and len(old)==stream["output_bytes"] and digest(old)==stream["output_sha256"]
sections["project"]=[(".text",0x180001000,old)]
anchors=[(0,"4883ec48668954244648894c2438488b4c2438"),(0x3d,"488b401848833800"),(0x50,"488b4018488b008b08")]
parts=[]
for key,items in sections.items():
    _,base,b=items[0]
    h=bytes.fromhex(anchors[0][1])
    starts=[m.start() for m in re.finditer(re.escape(h),b)]
    matches=[s for s in starts if all(b[s+i:s+i+len(bytes.fromhex(x))]==bytes.fromhex(x) for i,x in anchors)]
    records=[]
    for s in matches:
        entry=base+s
        ex=bounds(images[key],entry)
        span=ex[0]["range_bytes"] if len(ex)==1 else None
        records.append(dict(entry=hex(entry),decoded_offset=hex(s),exception_records=ex,
            matching_anchors=[dict(va=hex(entry+i),offset=hex(s+i),bytes=x,occurrences_in_text=b.count(bytes.fromhex(x))) for i,x in anchors],
            candidate_direct_calls=[dict(section=name,candidates=calls(buf,addr,entry)) for name,addr,buf in items],
            byte_matches_vs_launcher_160=sum(x==y for x,y in zip(b[s:s+160],sections["launcher"][0][2][0x323050:0x323050+160]))))
    parts.append(dict(sample=key,sha256=originals[key][1],first_anchor_hits=len(starts),matches=records))
assert parts[0]["matches"][0]["entry"]=="0x140324050" and parts[1]["matches"][0]["entry"]=="0x18032adf0"
_,base,data=sections["disk"][0]
with (out/"18032adf0-listing.csv").open(encoding="utf-8-sig",newline="") as f:
    listing=list(csv.DictReader(f))
cursor=0x18032adf0-base
for row in listing:
    raw=bytes.fromhex(row["bytes"]); i=int(row["decoded_text_offset"],16)
    assert i==cursor and int(row["address"],16)==base+i and data[i:i+len(raw)]==raw
    cursor+=len(raw)
assert cursor==0x18032ae90-base
result=dict(evidence_id="ALPHA18-COMPONENT-ADDRESS-HELPER",samples=parts,listing_rows=len(listing),listing_bytes=160,
    decoded_stream_mapping=["../launcher-static-20261111/stream-evidence.json","../core-static-20261111/mapped-stream-probe.json","../component-build-comparison-20261118/evidence.json"],
    limits=["Direct relative-call byte candidates are not execution observations; other transfer forms and other sections are outside scope.",
    "Decompiler signature omits the 16-bit register input. Post-call linear decoding is ambiguous. Specific API or account-service attribution unverified."])
(out/"cross-module.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
print([(s["sample"],[(m["entry"],m["exception_records"],m["byte_matches_vs_launcher_160"],[(x["section"],len(x["candidates"])) for x in m["candidate_direct_calls"]]) for m in s["matches"]]) for s in parts])

