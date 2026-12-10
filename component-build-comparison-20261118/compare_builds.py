"""Offline comparison of existing project FileBytes and the installed component; no target is loaded."""
import bisect
import csv
import hashlib
import json
import lzma
import re
import struct
from pathlib import Path

out=Path(__file__).resolve().parent
root=out.parent
old=(root/"dll-20261107/evidence/imported-Alpha_Enhanced.dll").read_bytes()
new=Path("C:/Alpha_Enhanced/Alpha_Enhanced.dll").read_bytes()
digest=lambda b: hashlib.sha256(b).hexdigest()
assert digest(old)=="5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903"
assert digest(new)=="8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef"
u16=lambda b,p:struct.unpack_from("<H",b,p)[0]
u32=lambda b,p:struct.unpack_from("<I",b,p)[0]
pe=u32(old,60)
opt=pe+24
assert old[pe:pe+4]==b"PE\0\0" and u16(old,opt)==0x20b
image_base=struct.unpack_from("<Q",old,opt+24)[0]
sec=opt+u16(old,pe+20)
sections=[]
for i in range(u16(old,pe+6)):
    p=sec+40*i
    sections.append((old[p:p+8].split(b"\0")[0].decode(),*struct.unpack_from("<IIII",old,p+8)))
def file_span(rva,size):
    for _,_,start,n,off in sections:
        if start<=rva and rva+size<=start+n and off+rva-start+size<=len(old):
            return off+rva-start
    raise ValueError(hex(rva))
# Require all six destination RVAs, including the differently named sixth section.
marker=struct.pack("<I",sections[0][2])
tables=[]
i=0
while (pos:=old.find(marker,i))!=-1:
    i=pos+1
    if pos>=4 and pos+44<=len(old) and all(u32(old,pos+8*k)==s[2] for k,s in enumerate(sections[:6])):
        tables.append(pos-4)
assert len(tables)==1
streams=[]
blocks=[]
for k,(name,n,rva,_,_) in enumerate(sections[:2]):
    rec=tables[0]+8*k
    source_rva, dest_rva=struct.unpack_from("<II",old,rec)
    assert dest_rva==rva
    p=file_span(source_rva,1)
    cap=((n+4095)//4096)*4096
    dec=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=[dict(id=lzma.FILTER_LZMA1,dict_size=64*1024*1024,lc=3,lp=0,pb=2)])
    data=dec.decompress(old[p:],max_length=cap+1)
    assert dec.eof and n<=len(data)<=cap
    consumed=len(old)-p-len(dec.unused_data)
    assert file_span(source_rva,consumed)==p
    streams.append(dict(section=name,record_file_offset=hex(rec),compressed_offset=hex(p),compressed_bytes=consumed,
                        destination_rva=hex(rva),output_bytes=len(data),output_sha256=digest(data)))
    blocks.append(data)
text,rdata=blocks
tva=image_base+sections[0][2]
rva_base=image_base+sections[1][2]
ex_rva,ex_size=struct.unpack_from("<II",old,opt+136)
p=file_span(ex_rva,ex_size)
records=sorted((a,b,off) for off in range(p,p+ex_size-11,12) for a,b in [struct.unpack_from("<II",old,off)] if a<b)
starts=[a for a,_,_ in records]
def containing(va):
    rva=va-image_base
    j=bisect.bisect_right(starts,rva)-1
    if j>=0 and records[j][0]<=rva<records[j][1]:
        a,b,off=records[j]
        return dict(begin=hex(image_base+a),end=hex(image_base+b),raw_pdata_offset=hex(off))
    return None
core=root/"core-static-20261111"
new_rd=(core/"unpacked-rdata.bin").read_bytes()
new_tx=(core/"unpacked-text.bin").read_bytes()
assert digest(new_rd)=="52a9454a7f5429cb87ebc8a9de74f6d266907dc614591b8cbc8d3290f32c338a"
assert digest(new_tx)=="5e9435d02941c203c4d6c39a21fd3a1da6e3e7044d7c89215bb848925b4369c0"
def literal_at(offset):
    return new_rd[offset:new_rd.index(0,offset)]
spec=[("endpoint",0x11fa6f0,None),("client_write",0x128c1b8,0x180de36c0),
      ("header_size",0x128e450,0x180df2dc0),("header_missing_colon",0x128e438,0x180df24e0),
      ("header_nul",0x128e420,0x180df24e0)]
literals=[]
targets={}
for label,cur_off,func in spec:
    raw=literal_at(cur_off)+b"\0"
    off=rdata.find(raw)
    assert off!=-1 and rdata.find(raw,off+1)==-1
    target=rva_base+off
    literals.append(dict(label=label,text=raw[:-1].decode("ascii"),project_data_va=hex(target),
                         project_decoded_offset=hex(off),disk_data_va=hex(0x180e90000+cur_off)))
    if func is not None:
        targets[target]=(label,func)
refs=[]
for m in re.finditer(rb"(?=([\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))",text,re.DOTALL):
    b=m.group(1)
    va=tva+m.start()
    dst=va+7+struct.unpack_from("<i",b,3)[0]
    if dst in targets:
        tag,func=targets[dst]
        refs.append(dict(label=tag,current_function=hex(func),project_lea_va=hex(va),decoded_offset=hex(m.start()),
                         bytes=b.hex(),project_string_va=hex(dst),exception=containing(va)))
comp=[]
for func in sorted({f for _,f in targets.values()}):
    group=[r for r in refs if r["current_function"]==hex(func)]
    bounds={r["exception"]["begin"] for r in group if r["exception"]}
    path=(root/("server-response-20261118" if func==0x180df24e0 else "http-delivery-review-20261118")/(f"{func:x}-listing.csv"))
    with path.open(encoding="utf-8-sig",newline="") as f:
        listing=list(csv.DictReader(f))
    for begin in sorted(bounds):
        va=int(begin,16)
        ex=next(r["exception"] for r in group if r["exception"] and r["exception"]["begin"]==begin)
        eq,within,anchored=0,0,[]
        for row in listing:
            cur=int(row["address"],16)
            op=bytes.fromhex(row["bytes"])
            o=int(row["decoded_text_offset"],16)
            assert new_tx[o:o+len(op)]==op
            proj=va+cur-func
            if proj+len(op)>int(ex["end"],16):
                continue
            within+=1
            off=proj-tva
            eq+=text[off:off+len(op)]==op
            for r in group:
                if proj==int(r["project_lea_va"],16) and row["instruction"].startswith("LEA") and any(
                        l["label"]==r["label"] and l["disk_data_va"] in row["instruction"].lower() for l in literals):
                    anchored.append(r["label"])
        comp.append(dict(current_function=hex(func),project_candidate=begin,project_candidate_decoded_offset=hex(va-tva),
                         references_to_matching_literals_at_same_instruction_offsets=sorted(set(anchored)),
                         current_listing_rows=len(listing),rows_fitting_interval=within,rows_identical_bytes_at_same_offset=eq,
                         same_va=va==func,project_pdata=ex))
result=dict(evidence_id="ALPHA18-PROJECT-BUILD-COMPARISON",current_disk_sha256=digest(new),project_filebytes_sha256=digest(old),
            project_table_offset=hex(tables[0]),streams=streams,literals=literals,references=refs,function_comparison=comp,
            limits=["Static VAs. Unpacked bytes have no individual raw-file offsets; stream offsets refer to the source DLL.",
                    "Exception metadata and matched byte slices do not establish execution or prove any account-server behavior.",
                    "The older project's packed Listing was not modified, and no complete executable image was emitted."])
# Independent call-edge comparison; the recorded current instruction calls the writer.
current_parser=0x180df24e0
current_writer=0x180de36c0
def unique_verified_candidate(va):
    candidates=[c for c in comp if int(c["current_function"],16)==va and c["references_to_matching_literals_at_same_instruction_offsets"]]
    assert len(candidates)==1
    return int(candidates[0]["project_candidate"],16)
project_parser=unique_verified_candidate(current_parser)
project_writer=unique_verified_candidate(current_writer)
def relcall(image, image_start, va):
    off=va-image_start
    op=image[off:off+5]
    assert op[0]==0xe8
    return dict(site=hex(va),decoded_offset=hex(off),bytes=op.hex(),
                target=hex(va+5+struct.unpack_from("<i",op,1)[0]))
cur_site=0x180df29ca
edge_new=relcall(new_tx,0x180001000,cur_site)
edge_old=relcall(text,tva,project_parser+cur_site-current_parser)
assert int(edge_old["target"],16)==project_writer and int(edge_new["target"],16)==current_writer
endpoint_va=int(literals[0]["project_data_va"],16)
endpoint_hits=[]
controls=[]
# Opcode-position scan also detects ordinary REX-prefixed encoding; no claim about indirect addressing.
for m in re.finditer(rb"(?=([\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))",text,re.DOTALL):
    raw=m.group(1)
    va=tva+m.start()
    dst=va+6+struct.unpack_from("<i",raw,2)[0]
    if dst==endpoint_va:
        endpoint_hits.append(dict(opcode_va=hex(va),offset=hex(m.start()),bytes=raw.hex()))
    if dst in targets:
        controls.append((hex(va),hex(dst)))
assert controls
result["confirmed_relative_calls"]={"current_disk":edge_new,"project_sample":edge_old}
result["project_endpoint_references"]={"scope":"Decoded .text only, RIP-relative LEA/MOV opcode patterns to exact start", "candidates":endpoint_hits,"control_matches":len(controls)}

(out/"evidence.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(dict(streams=len(streams),literals=literals,comp=comp)))

